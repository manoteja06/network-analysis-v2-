from flask import Flask, render_template, request, jsonify, redirect, url_for
from collections import Counter
import ipaddress
import os
import subprocess
import json
import glob
import shutil
from datetime import datetime, timezone
from elasticsearch import Elasticsearch
from werkzeug.utils import secure_filename
import hashlib
import urllib3
from urllib.parse import urlparse

try:
    import pyzeek
except Exception:
    pyzeek = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__, template_folder='.')
app.config['UPLOAD_FOLDER'] = 'zeek_uploads'
app.config['ZEEK_LOGS_FOLDER'] = 'zeek_logs'
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500MB max file size
app.config['ALLOWED_EXTENSIONS'] = {'pcap', 'pcapng'}

# Elasticsearch configuration
ES_HOST = os.getenv('ES_HOST', 'https://localhost:9200')
ES_API_KEY = os.getenv('ELASTIC_API_KEY','api-key')
ZEEK_BIN = os.getenv('ZEEK_BIN', shutil.which('zeek') or 'zeek')
es = None

try:
    es_kwargs = {
        'verify_certs': False,
        'ssl_show_warn': False,
        'request_timeout': 10,
    }
    if ES_API_KEY:
        es_kwargs['api_key'] = ES_API_KEY

    es = Elasticsearch(ES_HOST, **es_kwargs)
except Exception as e:
    print(f"Elasticsearch connection error: {e}")


def get_elasticsearch_status():
    if es is None:
        return False, 'Elasticsearch client not initialized'

    try:
        health = es.cluster.health(request_timeout=3)
        cluster_status = str(health.get('status', 'unknown')).lower()

        if cluster_status in {'green', 'yellow'}:
            return True, f'Connected to {ES_HOST} ({cluster_status})'
        if cluster_status == 'red':
            return False, f'Cluster is RED at {ES_HOST}'

        return False, f'Cluster status unknown at {ES_HOST} ({cluster_status})'
    except Exception as e:
        try:
            if es.ping(request_timeout=3):
                return True, f'Connected to {ES_HOST}'
        except Exception:
            pass
        return False, f'Connection error: {e}'


def get_site_status_context():
    connected, message = get_elasticsearch_status()
    return {
        'elastic_connected': connected,
        'elastic_message': message,
        'elasticsearch_connected': connected,
        'elasticsearch_message': message,
        'elasticsearch_host': ES_HOST,
    }

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

def process_pcap_with_zeek(pcap_path, output_dir):
    """Process PCAP file with Zeek"""
    try:
        # Create output directory if it doesn't exist
        os.makedirs(output_dir, exist_ok=True)
        
        # Run Zeek locally on the server where this Flask app is running.
        # Logs are emitted as JSON lines into the output directory.
        cmd = [
            ZEEK_BIN,
            '-C',
            '-r', pcap_path,
            '-e', 'redef LogAscii::use_json = T;',
            '-e', f'redef Log::default_logdir = "{output_dir}";',
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        if result.returncode != 0:
            return False, f"Zeek processing failed: {result.stderr}"
        
        return True, "PCAP processed successfully"
    except subprocess.TimeoutExpired:
        return False, "Zeek processing timeout"
    except FileNotFoundError:
        return False, "Zeek not installed. Please install Zeek first."
    except Exception as e:
        return False, f"Error processing PCAP: {str(e)}"

def parse_zeek_log(log_path):
    """Parse Zeek log file and return structured objects."""
    pyzeek_logs = _parse_zeek_log_with_pyzeek(log_path)
    if pyzeek_logs:
        return pyzeek_logs

    logs = []
    
    try:
        with open(log_path, 'r') as f:
            fields = []
            types = []

            for line in f:
                line = line.strip()
                
                # Skip empty lines
                if not line:
                    continue

                if line.startswith('#fields'):
                    fields = line.split('\t')[1:]
                    continue

                if line.startswith('#types'):
                    types = line.split('\t')[1:]
                    continue

                if line.startswith('#'):
                    continue

                try:
                    if line.startswith('{'):
                        logs.append(json.loads(line))
                        continue

                    if fields:
                        values = line.split('\t')
                        if len(values) != len(fields):
                            continue

                        entry = {}
                        for index, field in enumerate(fields):
                            value = values[index]
                            field_type = types[index] if index < len(types) else None

                            if value == '-':
                                entry[field] = None
                            elif field_type in {'count', 'int'}:
                                try:
                                    entry[field] = int(value)
                                except ValueError:
                                    entry[field] = value
                            elif field_type in {'double', 'interval'}:
                                try:
                                    entry[field] = float(value)
                                except ValueError:
                                    entry[field] = value
                            else:
                                entry[field] = value

                        logs.append(entry)
                except Exception:
                    continue
            
        return logs
    except Exception as e:
        print(f"Error parsing log {log_path}: {e}")
        return []


def _record_to_dict(record):
    if isinstance(record, dict):
        return record

    if hasattr(record, 'to_dict'):
        try:
            data = record.to_dict()
            if isinstance(data, dict):
                return data
        except Exception:
            pass

    if hasattr(record, '_asdict'):
        try:
            data = record._asdict()
            if isinstance(data, dict):
                return data
        except Exception:
            pass

    if hasattr(record, '__dict__'):
        try:
            return {k: v for k, v in record.__dict__.items() if not k.startswith('_')}
        except Exception:
            pass

    try:
        data = dict(record)
        if isinstance(data, dict):
            return data
    except Exception:
        pass

    return {}


def _normalize_pyzeek_result(records):
    normalized = []
    for record in records:
        data = _record_to_dict(record)
        if data:
            normalized.append(data)
    return normalized


def _parse_zeek_log_with_pyzeek(log_path):
    if pyzeek is None:
        return []

    attempts = []

    if hasattr(pyzeek, 'read'):
        attempts.append(lambda: pyzeek.read(log_path))
    if hasattr(pyzeek, 'parse'):
        attempts.append(lambda: pyzeek.parse(log_path))
    if hasattr(pyzeek, 'Reader'):
        attempts.append(lambda: list(pyzeek.Reader(log_path)))

    for attempt in attempts:
        try:
            result = attempt()
            if result is None:
                continue
            parsed = _normalize_pyzeek_result(result)
            if parsed:
                return parsed
        except Exception:
            continue

    return []


def _read_generated_logs():
    conn_logs = []
    dns_logs = []
    http_logs = []
    ssl_logs = []

    for log_path in glob.glob(os.path.join(app.config['ZEEK_LOGS_FOLDER'], '*', '*.log')):
        log_name = os.path.basename(log_path).replace('.log', '')
        parsed_logs = parse_zeek_log(log_path)

        if not parsed_logs:
            continue

        if log_name == 'conn':
            conn_logs.extend(parsed_logs)
        elif log_name == 'dns':
            dns_logs.extend(parsed_logs)
        elif log_name == 'http':
            http_logs.extend(parsed_logs)
        elif log_name == 'ssl':
            ssl_logs.extend(parsed_logs)

    return conn_logs, dns_logs, http_logs, ssl_logs

def index_to_elasticsearch(log_type, logs, pcap_id):
    """Index Zeek logs to Elasticsearch"""
    connected, message = get_elasticsearch_status()
    if not connected:
        return False, message
    
    try:
        index_name = f"zeek-{log_type}"
        
        for log in logs:
            log['@timestamp'] = datetime.now(timezone.utc).isoformat()
            log['pcap_id'] = pcap_id
            log['log_type'] = log_type
            
            es.index(index=index_name, document=log)
        
        return True, f"Indexed {len(logs)} {log_type} logs"
    except Exception as e:
        return False, f"Elasticsearch indexing error: {str(e)}"


def _fetch_index_documents(index_name, size=1000):
    try:
        result = es.search(
            index=index_name,
            body={
                'size': size,
                'sort': [{"@timestamp": {'order': 'desc'}}],
                'query': {'match_all': {}},
            }
        )
        return [hit['_source'] for hit in result.get('hits', {}).get('hits', [])]
    except Exception:
        return []


def _is_private_ip(value):
    try:
        return ipaddress.ip_address(str(value)).is_private
    except Exception:
        return False


def _format_counter(counter, limit=6):
    return [
        {'label': label, 'value': count}
        for label, count in counter.most_common(limit)
    ]


def _normalize_domain(value):
    if value is None:
        return None

    text = str(value).strip().lower()
    if not text or text in {'-', 'unknown', 'n/a'}:
        return None

    parsed = urlparse(text if '://' in text else f'//{text}')
    host = parsed.hostname or text.split('/', 1)[0].split(':', 1)[0]
    host = host.rstrip('.')
    return host or None


def _build_time_series(logs):
    buckets = Counter()
    for log in logs:
        timestamp = log.get('@timestamp') or log.get('ts')
        if not timestamp:
            continue
        try:
            if isinstance(timestamp, (int, float)):
                epoch_seconds = float(timestamp)
            else:
                raw = str(timestamp).strip()
                try:
                    epoch_seconds = float(raw)
                except ValueError:
                    parsed = datetime.fromisoformat(raw.replace('Z', '+00:00'))
                    epoch_seconds = parsed.timestamp()

            bucket_start = epoch_seconds - (epoch_seconds % 30)
            parsed = datetime.utcfromtimestamp(bucket_start)
            bucket = parsed.strftime('%m-%d %H:%M:%S')
            buckets[bucket] += 1
        except Exception:
            continue

    return [
        {'label': label, 'value': count}
        for label, count in sorted(buckets.items())
    ]


def _build_dashboard_stats():
    conn_logs, dns_logs, http_logs, ssl_logs = _read_generated_logs()

    transport_counts = Counter()
    application_counts = Counter()
    direction_counts = Counter()
    dns_domain_counts = Counter()
    url_domain_counts = Counter()
    ssl_server_counts = Counter()
    destination_counts = Counter()
    source_ips = set()

    for log in conn_logs:
        proto = str(log.get('proto') or log.get('transport') or 'unknown').upper()
        service = str(log.get('service') or 'unknown')
        origin = log.get('id.orig_h')
        destination = log.get('id.resp_h')

        if origin:
            source_ips.add(origin)
        if destination:
            destination_counts[str(destination)] += 1

        transport_counts[proto] += 1
        application_counts[service] += 1

        if _is_private_ip(origin) and not _is_private_ip(destination):
            direction_counts['Outbound'] += 1
        elif not _is_private_ip(origin) and _is_private_ip(destination):
            direction_counts['Inbound'] += 1
        elif _is_private_ip(origin) and _is_private_ip(destination):
            direction_counts['Internal'] += 1
        else:
            direction_counts['External'] += 1

    for log in dns_logs:
        query = _normalize_domain(log.get('query') or log.get('qname'))
        if query:
            dns_domain_counts[query] += 1

    for log in http_logs:
        host = _normalize_domain(log.get('host') or log.get('referrer') or log.get('uri'))
        if host:
            url_domain_counts[host] += 1

    for log in ssl_logs:
        server_name = _normalize_domain(log.get('server_name'))
        if server_name:
            ssl_server_counts[server_name] += 1

    recent_connections = sorted(
        conn_logs,
        key=lambda item: float(item.get('ts') or 0),
        reverse=True,
    )[:10]

    return {
        'total_connections': len(conn_logs),
        'total_dns_queries': len(dns_logs),
        'total_http_requests': len(http_logs),
        'unique_sources': len(source_ips),
        'transport_breakdown': _format_counter(transport_counts),
        'application_breakdown': _format_counter(application_counts),
        'direction_breakdown': _format_counter(direction_counts),
        'dns_breakdown': _format_counter(dns_domain_counts),
        'top_dns_domains': _format_counter(dns_domain_counts),
        'top_url_domains': _format_counter(url_domain_counts),
        'top_ssl_servers': _format_counter(ssl_server_counts),
        'top_destinations': _format_counter(destination_counts),
        'time_series': _build_time_series(conn_logs),
        'recent_connections': recent_connections,
    }

@app.route('/')
def index():
    return render_template('index.html', **get_site_status_context())

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html', **get_site_status_context())

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'pcapFile' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['pcapFile']
    
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    if file and allowed_file(file.filename):
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        os.makedirs(app.config['ZEEK_LOGS_FOLDER'], exist_ok=True)

        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        pcap_id = hashlib.md5(f"{filename}_{timestamp}".encode()).hexdigest()[:8]
        
        # Save uploaded file
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], f"{pcap_id}_{filename}")
        file.save(filepath)
        
        # Process with Zeek
        output_dir = os.path.join(app.config['ZEEK_LOGS_FOLDER'], pcap_id)
        success, message = process_pcap_with_zeek(filepath, output_dir)
        
        if not success:
            return jsonify({'error': message}), 500
        
        # Parse and index logs
        log_files = glob.glob(os.path.join(output_dir, '*.log'))
        indexed_logs = {}
        indexing_errors = {}
        
        for log_file in log_files:
            log_type = os.path.basename(log_file).replace('.log', '')
            logs = parse_zeek_log(log_file)
            
            if logs:
                success, msg = index_to_elasticsearch(log_type, logs, pcap_id)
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
    """Get dashboard statistics from Elasticsearch"""
    try:
        stats = _build_dashboard_stats()
        stats.update(get_site_status_context())
        return jsonify(stats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/recent-logs/<log_type>')
def get_recent_logs(log_type):
    """Get recent logs of a specific type"""
    try:
        page = request.args.get('page', type=int)
        per_page = request.args.get('per_page', type=int)

        logs = []
        for log_path in glob.glob(os.path.join(app.config['ZEEK_LOGS_FOLDER'], '*', f'{log_type}.log')):
            logs.extend(parse_zeek_log(log_path))

        if log_type == 'conn':
            logs = sorted(logs, key=lambda item: float(item.get('ts') or 0), reverse=True)

        # Backward-compatible behavior for existing consumers.
        if page is None and per_page is None:
            return jsonify(logs[:100])

        safe_page = max(page or 1, 1)
        safe_per_page = min(max(per_page or 100, 1), 500)
        total = len(logs)
        total_pages = max((total + safe_per_page - 1) // safe_per_page, 1)

        if safe_page > total_pages:
            safe_page = total_pages

        start = (safe_page - 1) * safe_per_page
        end = start + safe_per_page

        return jsonify({
            'logs': logs[start:end],
            'page': safe_page,
            'per_page': safe_per_page,
            'total': total,
            'total_pages': total_pages,
        })
    except Exception as e:
        if request.args.get('page') is not None or request.args.get('per_page') is not None:
            return jsonify({
                'logs': [],
                'page': 1,
                'per_page': 100,
                'total': 0,
                'total_pages': 1,
            })
        return jsonify([])

if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(app.config['ZEEK_LOGS_FOLDER'], exist_ok=True)
    
    app.run(debug=True, use_reloader=False, port=8000)
