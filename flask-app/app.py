from flask import Flask, render_template, request, jsonify
import hashlib
import os
import shutil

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
        return jsonify({
            'success': True,
            'internal_ip': internal_ip,
            'pcap_id': pcap_id,
            'total': len(data),
            'graph': {
                'nodes': [],
                'edges': [],
            },
            'data': data,
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(app.config['ZEEK_LOGS_FOLDER'], exist_ok=True)
    app.run(debug=True, use_reloader=False, port=9000)
