from flask import Flask, render_template, request, jsonify
from collections import defaultdict
import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import threading
import time

from elasticsearch import Elasticsearch
from werkzeug.utils import secure_filename
import urllib3

from zeek_analysis import (
    allowed_file,
    build_dashboard_stats,
    build_recent_logs,
    get_site_status_context,
    index_to_elasticsearch,
    process_pcap_with_zeek,
    parse_zeek_log,
    index_capture_documents,
)
from geo_ip import lookup_external_ip_geo_payload
from nmap_ip_details import (
    dnsbl_check as _dnsbl_check,
    get_vulnerabilities,
    guess_company_domain as _guess_company_domain,
    lookup_domain_whois as _lookup_domain_whois,
    lookup_ip_whois as _lookup_ip_whois,
    reverse_dns_lookup as _reverse_dns_lookup,
    scan_external_ip_with_nmap as _scan_external_ip_with_nmap,
)
import elastic

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__, template_folder='templates')
app.config['UPLOAD_FOLDER'] = os.path.join(BASE_DIR, 'zeek_uploads')
app.config['ZEEK_LOGS_FOLDER'] = os.path.join(BASE_DIR, 'zeek_logs')
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024
app.config['ALLOWED_EXTENSIONS'] = {'pcap', 'pcapng'}

ES_HOST = os.getenv('ES_HOST', 'https://localhost:9200')
ES_API_KEY = os.getenv('ELASTIC_API_KEY', 'NXR2SHFaMEJfNmhVUFhfOU5VWFE6Uzc3RTRxSGxUT3lCSEpPVmxaR0taQQ==')
NVD_API_KEY = os.getenv('NVD_API_KEY')
ZEEK_BIN = os.getenv('ZEEK_BIN', shutil.which('zeek') or 'zeek')
es = None
_BULK_FILE_STABILITY = {}
_BULK_LOCK = threading.Lock()
_BULK_THREAD_STARTED = False

_TLD_TYPES = {
    'com': 'Commercial TLD',
    'net': 'Network Infrastructure TLD',
    'org': 'Organization TLD',
    'edu': 'Educational TLD',
    'gov': 'Government TLD',
    'mil': 'Military TLD',
    'io': 'Technology TLD',
    'co': 'Company TLD',
    'biz': 'Business TLD',
    'info': 'Information TLD',
}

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
    elastic.create_ip_details_index()
except Exception as e:
    print(f'Warning: Could not create ip-details index: {e}')

try:
    elastic.create_dns_index()
except Exception as e:
    print(f'Warning: Could not create dns index: {e}')

try:
    elastic.create_metadata_index()
except Exception as e:
    print(f'Warning: Could not create metadata index: {e}')


def _find_uploaded_file(pcap_id):
    upload_dir = app.config['UPLOAD_FOLDER']
    if not os.path.isdir(upload_dir):
        return None

    prefix = f'{pcap_id}_'
    for name in os.listdir(upload_dir):
        if name.startswith(prefix):
            path = os.path.join(upload_dir, name)
            if os.path.isfile(path):
                return path
    return None


def _latest_uploaded_pcap_id(upload_folder):
    latest = None
    latest_ts = -1.0
    if not os.path.isdir(upload_folder):
        return None

    for name in os.listdir(upload_folder):
        path = os.path.join(upload_folder, name)
        if not os.path.isfile(path):
            continue
        pcap_id, sep, _ = name.partition('_')
        if not sep or len(pcap_id) != 8:
            continue
        if not re.fullmatch(r'[0-9a-fA-F]{8}', pcap_id):
            continue
        try:
            ts = os.path.getmtime(path)
        except Exception:
            continue
        if ts > latest_ts:
            latest_ts = ts
            latest = pcap_id.lower()

    return latest


def _build_internal_ip_rows_from_pcap_doc(pcap_doc):
    counts = defaultdict(int)
    for ext in (pcap_doc or {}).get('external_ips') or []:
        for internal in (ext.get('internal_ips') or []):
            internal_ip = str(internal.get('ip') or '').strip()
            if not internal_ip:
                continue
            counts[internal_ip] += int(internal.get('packet_count') or 0)

    for rec in (pcap_doc or {}).get('internal_connections') or []:
        internal_ip = str(rec.get('internal_ip') or '').strip()
        if not internal_ip:
            continue
        counts[internal_ip] += int(rec.get('packet_count') or 0)

    rows = [
        {'ip': ip, 'packet_count': value, 'remarks': 'Internal host'}
        for ip, value in counts.items()
    ]
    rows.sort(key=lambda item: int(item.get('packet_count') or 0), reverse=True)
    return rows


def _is_allowed_capture_file(filename):
    name = str(filename or '').strip().lower()
    if not name or '.' not in name:
        return False
    ext = name.rsplit('.', 1)[-1]
    return ext in app.config['ALLOWED_EXTENSIONS']


def _extract_prefixed_pcap_id(filename):
    name = str(filename or '').strip()
    match = re.match(r'^([0-9a-f]{8})_(.+)$', name, re.IGNORECASE)
    if not match:
        return None, name
    return match.group(1).lower(), match.group(2)


def _ensure_prefixed_upload_file(filepath):
    filename = os.path.basename(filepath)
    pcap_id, original_name = _extract_prefixed_pcap_id(filename)
    if pcap_id:
        return pcap_id, original_name, filepath

    try:
        file_stat = os.stat(filepath)
        seed = f"{filename}_{int(file_stat.st_mtime)}_{int(file_stat.st_size)}"
    except Exception:
        seed = f"{filename}_{time.time()}"

    pcap_id = hashlib.md5(seed.encode()).hexdigest()[:8]
    target_name = f'{pcap_id}_{filename}'
    target_path = os.path.join(os.path.dirname(filepath), target_name)

    if filepath != target_path:
        suffix = 1
        while os.path.exists(target_path):
            candidate_id = hashlib.md5(f'{seed}_{suffix}'.encode()).hexdigest()[:8]
            target_name = f'{candidate_id}_{filename}'
            target_path = os.path.join(os.path.dirname(filepath), target_name)
            suffix += 1
        os.rename(filepath, target_path)
        pcap_id, original_name = _extract_prefixed_pcap_id(os.path.basename(target_path))
        return pcap_id, original_name, target_path

    return pcap_id, original_name, filepath


def _capture_logs_exist(pcap_id):
    output_dir = os.path.join(app.config['ZEEK_LOGS_FOLDER'], pcap_id)
    if not os.path.isdir(output_dir):
        return False
    return any(name.endswith('.log') for name in os.listdir(output_dir))


def _process_capture(filepath, pcap_id):
    output_dir = os.path.join(app.config['ZEEK_LOGS_FOLDER'], pcap_id)
    if _capture_logs_exist(pcap_id):
        return {
            'success': True,
            'pcap_id': pcap_id,
            'message': 'Capture already processed',
            'indexed_logs': {},
            'indexing_errors': {},
        }

    success, message = process_pcap_with_zeek(filepath, output_dir, ZEEK_BIN)
    if not success:
        return {
            'success': False,
            'pcap_id': pcap_id,
            'message': message,
            'indexed_logs': {},
            'indexing_errors': {},
        }

    ingest_ok, ingest_message = index_capture_documents(app.config['UPLOAD_FOLDER'], app.config['ZEEK_LOGS_FOLDER'], pcap_id)
    if not ingest_ok:
        print(f"Warning: Failed to index capture documents for {pcap_id}: {ingest_message}")

    indexed_logs = {}
    indexing_errors = {}
    for log_file in os.listdir(output_dir):
        if not log_file.endswith('.log'):
            continue
        log_type = log_file.replace('.log', '')
        
        # Skip conn.log and files.log - they stay local (not indexed to DB)
        if log_type in ('conn', 'files'):
            continue
            
        logs = parse_zeek_log(os.path.join(output_dir, log_file))
        if logs:
            indexed_ok, index_msg = index_to_elasticsearch(es, ES_HOST, log_type, logs, pcap_id)
            if indexed_ok:
                indexed_logs[log_type] = len(logs)
            else:
                indexing_errors[log_type] = index_msg

    return {
        'success': True,
        'pcap_id': pcap_id,
        'message': 'PCAP processed successfully',
        'indexed_logs': indexed_logs,
        'indexing_errors': indexing_errors,
    }


def _bulk_capture_worker():
    while True:
        try:
            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            os.makedirs(app.config['ZEEK_LOGS_FOLDER'], exist_ok=True)

            current_files = set()
            for filename in os.listdir(app.config['UPLOAD_FOLDER']):
                if not _is_allowed_capture_file(filename):
                    continue

                filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                if not os.path.isfile(filepath):
                    continue
                current_files.add(filepath)

                prefixed_id, _ = _extract_prefixed_pcap_id(filename)
                if prefixed_id and _capture_logs_exist(prefixed_id):
                    _BULK_FILE_STABILITY.pop(filepath, None)
                    continue

                try:
                    size_now = os.path.getsize(filepath)
                except Exception:
                    continue

                state = _BULK_FILE_STABILITY.get(filepath)
                if not state or state.get('size') != size_now:
                    _BULK_FILE_STABILITY[filepath] = {'size': size_now, 'stable_count': 0}
                    continue

                state['stable_count'] = int(state.get('stable_count') or 0) + 1
                if state['stable_count'] < 2:
                    continue

                with _BULK_LOCK:
                    current_path = filepath
                    try:
                        current_id, _, current_path = _ensure_prefixed_upload_file(current_path)
                        result = _process_capture(current_path, current_id)
                        if result.get('success'):
                            print(f"Auto processed capture {current_id} from zeek_uploads")
                        else:
                            print(f"Auto processing failed for {current_id}: {result.get('message')}")
                    except Exception as error:
                        print(f'Auto bulk processing error for {filepath}: {error}')
                    finally:
                        _BULK_FILE_STABILITY.pop(filepath, None)
                        if current_path != filepath:
                            _BULK_FILE_STABILITY.pop(current_path, None)

            stale = [path for path in list(_BULK_FILE_STABILITY.keys()) if path not in current_files]
            for path in stale:
                _BULK_FILE_STABILITY.pop(path, None)
        except Exception as error:
            print(f'Bulk capture watcher error: {error}')

        time.sleep(4)


def _start_bulk_capture_worker_once():
    global _BULK_THREAD_STARTED
    if _BULK_THREAD_STARTED:
        return
    _BULK_THREAD_STARTED = True
    worker = threading.Thread(target=_bulk_capture_worker, daemon=True, name='bulk-capture-worker')
    worker.start()



@app.route('/')
def index():
    return render_template('index.html', active_page='home', **get_site_status_context(es, ES_HOST))


@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html', active_page='dashboard', **get_site_status_context(es, ES_HOST))


@app.route('/details')
def details():
    return render_template('details.html', active_page='details', **get_site_status_context(es, ES_HOST))


@app.route('/captures')
def captures():
    return render_template('captures.html', active_page='captures', **get_site_status_context(es, ES_HOST))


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

        result = _process_capture(filepath, pcap_id)
        if not result.get('success'):
            return jsonify({'error': result.get('message') or 'Failed to process PCAP'}), 500

        return jsonify(result)

    return jsonify({'error': 'Invalid file type'}), 400


def _empty_dashboard_stats(site_context):
    return {
        'file_id': None,
        'file_name': None,
        'total_packets': 0,
        'total_connections': 0,
        'exact_pcap_packets': None,
        'total_dns_queries': 0,
        'total_http_requests': 0,
        'total_bytes': 0,
        'duration_seconds': None,
        'attack_duration_seconds': None,
        'start_time_utc': None,
        'end_time_utc': None,
        'malware_type': None,
        'infected_host': None,
        'hostname': None,
        'attack_flow': [],
        'unique_sources': 0,
        'transport_breakdown': [],
        'application_breakdown': [],
        'direction_breakdown': [],
        'dns_breakdown': [],
        'dns_domains': [],
        'url_domains': [],
        'ssl_servers': [],
        'destinations': [],
        'top_dns_domains': [],
        'top_url_domains': [],
        'top_ssl_servers': [],
        'top_destinations': [],
        'time_series': [],
        'recent_connections': [],
        'external_ips': [],
        'internal_ips': [],
        'dns_queries': [],
        'ioc_ips': [],
        'ioc_domains': [],
        'ioc_urls': [],
        'protocols': [],
        'ports': [],
        'user_agents': [],
        'file_payloads': [],
        'ftp_session': {},
        'summary': {},
        'db_unavailable': True,
        **site_context,
    }


@app.route('/api/stats')
def get_stats():
    try:
        site_context = get_site_status_context(es, ES_HOST)
        if not site_context.get('elastic_connected'):
            return jsonify(_empty_dashboard_stats(site_context))

        selected_pcap_id = request.args.get('pcap_id') or _latest_uploaded_pcap_id(app.config['UPLOAD_FOLDER'])
        if not selected_pcap_id:
            return jsonify(_empty_dashboard_stats(site_context))

        file_stats = build_dashboard_stats(app.config['UPLOAD_FOLDER'], app.config['ZEEK_LOGS_FOLDER'], selected_pcap_id)

        pcap_doc = elastic.get_pcap_analysis(selected_pcap_id) or {}
        dns_doc = elastic.get_dns_activity(selected_pcap_id) or {}
        metadata_doc = elastic.get_metadata(selected_pcap_id) or {}

        capture_summary = (metadata_doc.get('capture_summary') or {})
        breakdown = (metadata_doc.get('network_traffic_breakdown') or {})
        external_ips = list(pcap_doc.get('external_ips') or [])
        internal_connections = list(pcap_doc.get('internal_connections') or [])
        internal_ips = _build_internal_ip_rows_from_pcap_doc(pcap_doc)
        file_name = capture_summary.get('file_name') or pcap_doc.get('pcap_filename') or selected_pcap_id
        total_packets = capture_summary.get('pcap_packets')
        total_connections = capture_summary.get('connections')
        exact_pcap_packets = capture_summary.get('pcap_packets')
        total_bytes = int(round((float(capture_summary.get('bytes_kb') or 0.0) * 1024))) if capture_summary.get('bytes_kb') is not None else None
        duration_seconds = capture_summary.get('duration_seconds')
        start_time_utc = capture_summary.get('start_utc')
        end_time_utc = capture_summary.get('end_utc')
        infected_host = capture_summary.get('infected_host')
        hostname = capture_summary.get('hostname')

        ioc_ips = [
            {
                'ip': row.get('ip'),
                'reason': 'Repeated external connections' if int(row.get('packet_count') or 0) >= 3 else 'Observed on outbound traffic',
            }
            for row in external_ips
            if row.get('ip')
        ]

        destinations = [
            {'label': row.get('ip'), 'value': int(row.get('packet_count') or 0)}
            for row in external_ips
            if row.get('ip')
        ]
        destinations.sort(key=lambda item: int(item.get('value') or 0), reverse=True)
        destinations = destinations[:5]

        stats = {
            'file_id': selected_pcap_id,
            'file_name': file_name,
            'total_packets': total_packets,
            'total_connections': total_connections,
            'exact_pcap_packets': exact_pcap_packets,
            'total_dns_queries': len(dns_doc.get('dns_queries') or []),
            'total_http_requests': len(dns_doc.get('urls_identified') or []),
            'total_bytes': total_bytes,
            'duration_seconds': duration_seconds,
            'attack_duration_seconds': duration_seconds,
            'start_time_utc': start_time_utc,
            'end_time_utc': end_time_utc,
            'malware_type': metadata_doc.get('malware_type') or 'Suspicious network activity',
            'infected_host': infected_host,
            'hostname': hostname,
            'attack_flow': [],
            'unique_sources': 0,
            'transport_breakdown': list(breakdown.get('transport') or []),
            'application_breakdown': list(breakdown.get('application') or []),
            'direction_breakdown': list(breakdown.get('direction') or []),
            'dns_breakdown': list(dns_doc.get('dns_domains') or []),
            'dns_domains': list(dns_doc.get('dns_domains') or []),
            'url_domains': list(dns_doc.get('url_domains') or []),
            'ssl_servers': list(dns_doc.get('ssl_servers') or []),
            'destinations': destinations,
            'top_dns_domains': list(dns_doc.get('dns_domains') or []),
            'top_url_domains': list(dns_doc.get('url_domains') or []),
            'top_ssl_servers': list(dns_doc.get('ssl_servers') or []),
            'top_destinations': destinations,
            'time_series': file_stats.get('time_series', []),
            'recent_connections': file_stats.get('recent_connections', []),
            'external_ips': external_ips,
            'internal_connections': internal_connections,
            'internal_ips': internal_ips,
            'dns_queries': list(dns_doc.get('dns_queries') or []),
            'ioc_ips': ioc_ips,
            'ioc_domains': list(dns_doc.get('domains_identified') or []),
            'ioc_urls': list(dns_doc.get('urls_identified') or []),
            'protocols': list(metadata_doc.get('protocols') or []),
            'ports': list(metadata_doc.get('ports') or []),
            'user_agents': list(metadata_doc.get('user_agents') or []),
            # Keep files panel sourced from files.log via current parser path.
            'file_payloads': file_stats.get('file_payloads', []),
            'ftp_session': metadata_doc.get('ftp_session') or {},
            'summary': {
                'file_id': selected_pcap_id,
                'file_name': file_name,
                'total_packets': total_packets,
                'total_connections': total_connections,
                'exact_pcap_packets': exact_pcap_packets,
                'total_bytes': total_bytes,
                'duration_seconds': duration_seconds,
                'start_time_utc': start_time_utc,
                'end_time_utc': end_time_utc,
                'malware_type': metadata_doc.get('malware_type') or 'Suspicious network activity',
                'infected_host': infected_host,
                'hostname': hostname,
                'attack_flow': [],
            },
        }

        stats.update(site_context)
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


@app.route('/api/pcaps')
def get_pcaps_paginated():
    """List captures with pagination and filename search for home page library."""
    try:
        page = request.args.get('page', default=1, type=int)
        per_page = request.args.get('per_page', default=12, type=int)
        search = str(request.args.get('search', default='', type=str) or '').strip().lower()

        page = max(1, page)
        per_page = max(1, min(per_page, 100))

        records = []
        seen_ids = set()

        for row in (elastic.get_all_pcap_analyses() or []):
            if not isinstance(row, dict):
                continue
            pcap_id = str(row.get('pcap_id') or '').strip()
            filename = str(row.get('pcap_filename') or '').strip()
            if not pcap_id or not filename:
                continue
            if search and search not in filename.lower():
                continue

            file_size = row.get('total_bytes')
            if not isinstance(file_size, (int, float)) or file_size <= 0:
                path = _find_uploaded_file(pcap_id)
                if path:
                    try:
                        file_size = os.path.getsize(path)
                    except Exception:
                        file_size = 0

            records.append({
                'pcap_id': pcap_id,
                'filename': filename,
                'size': int(file_size or 0),
                'packets': row.get('total_packets'),
                'duration': row.get('duration_seconds'),
                'source': 'elasticsearch',
            })
            seen_ids.add(pcap_id)

        upload_dir = app.config['UPLOAD_FOLDER']
        if os.path.isdir(upload_dir):
            for name in os.listdir(upload_dir):
                path = os.path.join(upload_dir, name)
                if not os.path.isfile(path):
                    continue

                parts = name.split('_', 1)
                if len(parts) != 2:
                    continue
                pcap_id, filename = parts[0].strip(), parts[1].strip()
                if not pcap_id or pcap_id in seen_ids:
                    continue
                if search and search not in filename.lower():
                    continue

                try:
                    file_size = os.path.getsize(path)
                except Exception:
                    file_size = 0

                records.append({
                    'pcap_id': pcap_id,
                    'filename': filename,
                    'size': int(file_size or 0),
                    'packets': None,
                    'duration': None,
                    'source': 'disk',
                })
                seen_ids.add(pcap_id)

        records.sort(key=lambda item: str(item.get('filename') or '').lower())

        total = len(records)
        total_pages = max(1, (total + per_page - 1) // per_page)
        page = min(page, total_pages)

        start = (page - 1) * per_page
        end = start + per_page
        page_data = records[start:end]

        return jsonify({
            'success': True,
            'data': page_data,
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total,
                'total_pages': total_pages,
            },
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'data': [], 'pagination': {'page': 1, 'per_page': 12, 'total': 0, 'total_pages': 1}}), 500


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


@app.route('/api/external-ip/<ip_address>/details')
def get_external_ip_details(ip_address):
    """Get detailed intel for a single external IPv4 (without AbuseIPDB)."""
    try:
        ip = str(ip_address).strip()
        try:
            parsed = ipaddress.ip_address(ip)
        except Exception:
            return jsonify({'success': False, 'error': 'Invalid IP address'}), 400

        if parsed.version != 4:
            return jsonify({'success': False, 'error': 'Only IPv4 is currently supported'}), 400

        cached = elastic.get_ip_details(ip)
        if isinstance(cached, dict):
            cached.pop('doc_kind', None)
            return jsonify({'success': True, 'data': cached})

        whois = _lookup_ip_whois(ip)
        nmap_details = _scan_external_ip_with_nmap(ip)
        reverse_dns = _reverse_dns_lookup(ip)
        dnsbl = _dnsbl_check(ip)
        selected_pcap_id = request.args.get('pcap_id') or None
        connected_internal_ips = elastic.get_connected_internal_ips_for_external_ip(ip, pcap_id=selected_pcap_id)
        geo_payload = lookup_external_ip_geo_payload(ip, whois_data=whois)

        company_domain = _guess_company_domain(reverse_dns.get('name'), whois)
        domain_whois_info = _lookup_domain_whois(company_domain)
        website = company_domain if company_domain else None
        tld = company_domain.rsplit('.', 1)[-1].lower() if company_domain and '.' in company_domain else None

        enriched_services = []
        for service in (nmap_details.get('services') or []):
            svc = dict(service)
            vuln_data = get_vulnerabilities(svc, limit=5)
            svc['vulnerabilities'] = vuln_data.get('vulnerabilities') or []
            svc['vulnerability_lookup'] = {
                'status': vuln_data.get('status'),
                'query': vuln_data.get('query'),
                'error': vuln_data.get('error'),
            }
            enriched_services.append(svc)

        nmap_payload = dict(nmap_details)
        nmap_payload['services'] = enriched_services

        payload = {
            'ip': ip,
            'reverse_dns': reverse_dns,
            'geo': geo_payload,
            'network': {
                'owner': whois.get('network_owner') or whois.get('asn_description'),
                'asn': whois.get('asn'),
                'cidr': whois.get('cidr'),
                'assigned': whois.get('assigned'),
                'country': whois.get('country'),
                'connected_internal_ips': connected_internal_ips,
            },
            'domain': {
                'website': website,
                'domain': company_domain,
                'tld': tld,
                'tld_type': _TLD_TYPES.get(tld, 'Country/Generic TLD') if tld else None,
                'registrar': domain_whois_info.get('registrar'),
                'whois_status': domain_whois_info.get('status'),
            },
            'dnsbl': dnsbl,
            'whois': whois,
            'nmap': nmap_payload,
        }

        pcap_refs = []
        source_docs = []
        if selected_pcap_id:
            source_docs = [elastic.get_pcap_analysis(selected_pcap_id)]
        else:
            source_docs = elastic.search_pcap_by_external_ip(ip)

        for doc in (source_docs or []):
            if not isinstance(doc, dict):
                continue
            ref_id = str(doc.get('pcap_id') or '').strip()
            if not ref_id:
                continue
            pcap_refs.append({
                'pcap_id': ref_id,
                'pcap_filename': doc.get('pcap_filename'),
            })

        unique_refs = {}
        for ref in pcap_refs:
            key = ref.get('pcap_id')
            if key and key not in unique_refs:
                unique_refs[key] = ref

        elastic.index_ip_details(ip, payload, pcap_refs=list(unique_refs.values()))

        return jsonify({'success': True, 'data': payload})
    except Exception as error:
        return jsonify({'success': False, 'error': str(error)}), 500


if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(app.config['ZEEK_LOGS_FOLDER'], exist_ok=True)
    _start_bulk_capture_worker_once()
    app.run(debug=True, use_reloader=False, port=8000)
