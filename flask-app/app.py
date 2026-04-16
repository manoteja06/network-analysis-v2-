from flask import Flask, render_template, request, jsonify
import hashlib
import ipaddress
import os
import shutil

from elasticsearch import Elasticsearch
from werkzeug.utils import secure_filename
import urllib3
try:
    import nmap
except Exception:
    nmap = None

from zeek_analysis import (
    allowed_file,
    build_dashboard_stats,
    build_recent_logs,
    get_site_status_context,
    index_to_elasticsearch,
    process_pcap_with_zeek,
    parse_zeek_log,
)
import elastic

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__, template_folder='templates')
app.config['UPLOAD_FOLDER'] = 'zeek_uploads'
app.config['ZEEK_LOGS_FOLDER'] = 'zeek_logs'
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024
app.config['ALLOWED_EXTENSIONS'] = {'pcap', 'pcapng'}

ES_HOST = os.getenv('ES_HOST', 'https://localhost:9200')
ES_API_KEY = os.getenv('ELASTIC_API_KEY', 'dzJhT2o1MEJfOHZZQ0FTLXhadnA6TWwwWmlUOElRQ1MwcmpyZXF2ejBXdw==')
ZEEK_BIN = os.getenv('ZEEK_BIN', shutil.which('zeek') or 'zeek')
es = None
_NMAP_SCANNER = None
_NMAP_CACHE = {}

try:
    es_kwargs = {
        'verify_certs': False,
        'ssl_show_warn': False,
        'request_timeout': 10,
    }
    if ES_API_KEY:
        es_kwargs['api_key'] = ES_API_KEY
    es = Elasticsearch(ES_HOST, **es_kwargs)
except Exception as error:
    print(f'Elasticsearch connection error: {error}')

try:
    elastic.create_pcap_index()
except Exception as e:
    print(f'Warning: Could not create Elasticsearch index: {e}')


def _is_scanable_external_ipv4(ip):
    try:
        ip_obj = ipaddress.ip_address(str(ip))
        return (
            ip_obj.version == 4
            and not ip_obj.is_private
            and not ip_obj.is_loopback
            and not ip_obj.is_multicast
            and not ip_obj.is_link_local
            and not ip_obj.is_reserved
        )
    except Exception:
        return False


def _get_nmap_scanner():
    global _NMAP_SCANNER
    if _NMAP_SCANNER is not None:
        return _NMAP_SCANNER

    if nmap is None:
        return None

    try:
        _NMAP_SCANNER = nmap.PortScanner()
    except Exception:
        _NMAP_SCANNER = None
    return _NMAP_SCANNER


def _scan_external_ip_with_nmap(ip):
    if ip in _NMAP_CACHE:
        return _NMAP_CACHE[ip]

    default_result = {
        'hostname': None,
        'os': None,
        'open_ports': [],
        'status': 'not_scanned',
    }

    if not _is_scanable_external_ipv4(ip):
        result = {**default_result, 'status': 'skipped'}
        _NMAP_CACHE[ip] = result
        return result

    scanner = _get_nmap_scanner()
    if scanner is None:
        result = {**default_result, 'status': 'nmap_unavailable'}
        _NMAP_CACHE[ip] = result
        return result

    try:
        scan_data = scanner.scan(
            hosts=str(ip),
            arguments='-Pn -sV -O --open --host-timeout 15s --max-retries 1',
        )
    except Exception:
        try:
            scan_data = scanner.scan(
                hosts=str(ip),
                arguments='-Pn -sV --open --host-timeout 12s --max-retries 1',
            )
        except Exception as error:
            result = {**default_result, 'status': 'error', 'error': str(error)}
            _NMAP_CACHE[ip] = result
            return result

    host = (((scan_data or {}).get('scan') or {}).get(str(ip)) or {})
    hostnames = host.get('hostnames') or []
    hostname = next((item.get('name') for item in hostnames if item.get('name')), None)

    os_match = None
    for match in (host.get('osmatch') or []):
        name = match.get('name')
        if name:
            accuracy = match.get('accuracy')
            os_match = f"{name} ({accuracy}%)" if accuracy else name
            break

    open_ports = []
    for proto in ('tcp', 'udp'):
        for port, details in (host.get(proto) or {}).items():
            if str((details or {}).get('state', '')).lower() != 'open':
                continue
            service = (details or {}).get('name') or ''
            product = (details or {}).get('product') or ''
            version = (details or {}).get('version') or ''
            description = ' '.join(part for part in [service, product, version] if part).strip()
            if description:
                open_ports.append(f'{port}/{proto} ({description})')
            else:
                open_ports.append(f'{port}/{proto}')

    result = {
        'hostname': hostname,
        'os': os_match,
        'open_ports': sorted(open_ports),
        'status': 'ok',
    }
    _NMAP_CACHE[ip] = result
    return result



@app.route('/')
def index():
    return render_template('index.html', active_page='home', **get_site_status_context(es, ES_HOST))


@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html', active_page='dashboard', **get_site_status_context(es, ES_HOST))


@app.route('/details')
def details():
    return render_template('details.html', active_page='details', **get_site_status_context(es, ES_HOST))


@app.route('/upload', methods=['POST'])
def upload_file():
    if 'pcapFile' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400

    file = request.files['pcapFile']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400

    if file and allowed_file(file.filename, app.config['ALLOWED_EXTENSIONS']):
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        os.makedirs(app.config['ZEEK_LOGS_FOLDER'], exist_ok=True)

        filename = secure_filename(file.filename)
        timestamp = hashlib.md5(f"{filename}_{os.getpid()}_{os.urandom(8).hex()}".encode()).hexdigest()[:8]
        pcap_id = timestamp

        filepath = os.path.join(app.config['UPLOAD_FOLDER'], f'{pcap_id}_{filename}')
        file.save(filepath)

        output_dir = os.path.join(app.config['ZEEK_LOGS_FOLDER'], pcap_id)
        success, message = process_pcap_with_zeek(filepath, output_dir, ZEEK_BIN)
        if not success:
            return jsonify({'error': message}), 500

        indexed_logs = {}
        indexing_errors = {}
        for log_file in os.listdir(output_dir):
            if not log_file.endswith('.log'):
                continue
            log_type = log_file.replace('.log', '')
            logs = parse_zeek_log(os.path.join(output_dir, log_file))
            if logs:
                success, msg = index_to_elasticsearch(es, ES_HOST, log_type, logs, pcap_id)
                if success:
                    indexed_logs[log_type] = len(logs)
                else:
                    indexing_errors[log_type] = msg

        return jsonify({
            'success': True,
            'pcap_id': pcap_id,
            'message': 'PCAP processed successfully',
            'indexed_logs': indexed_logs,
            'indexing_errors': indexing_errors,
        })

    return jsonify({'error': 'Invalid file type'}), 400


@app.route('/api/stats')
def get_stats():
    try:
        stats = build_dashboard_stats(app.config['UPLOAD_FOLDER'], app.config['ZEEK_LOGS_FOLDER'], request.args.get('pcap_id') or None)
        stats.update(get_site_status_context(es, ES_HOST))
        return jsonify(stats)
    except Exception as error:
        return jsonify({'error': str(error)}), 500


@app.route('/api/recent-logs/<log_type>')
def get_recent_logs(log_type):
    try:
        page = request.args.get('page', type=int)
        per_page = request.args.get('per_page', type=int)
        logs = build_recent_logs(app.config['ZEEK_LOGS_FOLDER'], log_type, page=page, per_page=per_page)
        return jsonify(logs)
    except Exception:
        if request.args.get('page') is not None or request.args.get('per_page') is not None:
            return jsonify({
                'logs': [],
                'page': 1,
                'per_page': 100,
                'total': 0,
                'total_pages': 1,
            })
        return jsonify([])



@app.route('/api/pcap/<pcap_id>')
def get_pcap_analysis(pcap_id):
    """Get pcap analysis by pcap_id (folder name like 96a69c1a)"""
    try:
        data = elastic.get_pcap_analysis(pcap_id)
        if data:
            return jsonify({'success': True, 'data': data})
        else:
            return jsonify({'success': False, 'error': f'No analysis found for pcap_id: {pcap_id}'}), 404
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/pcap/all')
def get_all_pcap_analyses():
    """Get all indexed pcap analyses"""
    try:
        data = elastic.get_all_pcap_analyses()
        return jsonify({'success': True, 'total': len(data), 'data': data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/pcap/search/ip/<ip_address>')
def search_pcap_by_ip(ip_address):
    """Search analyses containing a specific external IP"""
    try:
        data = elastic.search_pcap_by_external_ip(ip_address)
        return jsonify({'success': True, 'total': len(data), 'data': data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/pcap/search/country/<country>')
def search_pcap_by_country_api(country):
    """Search analyses with external IPs from a specific country"""
    try:
        data = elastic.search_pcap_by_country(country)
        return jsonify({'success': True, 'total': len(data), 'data': data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/pcap/search/isp/<isp>')
def search_pcap_by_isp_api(isp):
    """Search analyses with external IPs from a specific ISP"""
    try:
        data = elastic.search_pcap_by_isp(isp)
        return jsonify({'success': True, 'total': len(data), 'data': data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/pcap/internal/<internal_ip>/connections')
def get_internal_ip_connections(internal_ip):
    """Get external IPs connected to a specific internal IP from Elasticsearch."""
    try:
        pcap_id = request.args.get('pcap_id') or None
        limit = request.args.get('limit', default=50, type=int)
        limit = max(1, min(limit, 200))

        data = elastic.get_external_connections_for_internal_ip(internal_ip, pcap_id=pcap_id, max_results=limit)
        enriched_data = []
        for item in data:
            row = dict(item)
            is_external_peer = str(row.get('peer_type') or '').lower() == 'external'
            peer_ip = row.get('external_ip')
            row['nmap'] = _scan_external_ip_with_nmap(peer_ip) if is_external_peer and peer_ip else {
                'hostname': None,
                'os': None,
                'open_ports': [],
                'status': 'skipped',
            }
            enriched_data.append(row)

        return jsonify({
            'success': True,
            'internal_ip': internal_ip,
            'pcap_id': pcap_id,
            'total': len(enriched_data),
            'graph': {
                'nodes': [],
                'edges': [],
            },
            'data': enriched_data,
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(app.config['ZEEK_LOGS_FOLDER'], exist_ok=True)
    app.run(debug=True, use_reloader=False, port=9000)
