from elasticsearch import Elasticsearch
from elasticsearch.exceptions import NotFoundError
import json


es = Elasticsearch(
    "https://localhost:9200",
    api_key='dzJhT2o1MEJfOHZZQ0FTLXhadnA6TWwwWmlUOElRQ1MwcmpyZXF2ejBXdw==',
    verify_certs=False
)


PCAP_INDEX = "pcap-analysis"

def create_pcap_index():
    mapping = {
        "mappings": {
            "properties": {
                "pcap_id": {"type": "keyword"},
                "pcap_filename": {"type": "text"},
                "analysis_timestamp": {"type": "date"},
                "external_ips": {
                    "type": "nested",
                    "properties": {
                        "ip": {"type": "ip"},
                        "packet_count": {"type": "integer"},
                        "country": {"type": "keyword"},
                        "city": {"type": "text"},
                        "location": {"type": "geo_point"},
                        "latitude": {"type": "double"},
                        "longitude": {"type": "double"},
                        "isp": {"type": "text"},
                        "internal_ips": {
                            "type": "nested",
                            "properties": {
                                "ip": {"type": "ip"},
                                "packet_count": {"type": "integer"}
                            }
                        }
                    }
                }
                ,"internal_connections": {
                    "type": "nested",
                    "properties": {
                        "internal_ip": {"type": "ip"},
                        "connected_ip": {"type": "ip"},
                        "packet_count": {"type": "integer"},
                        "connection_type": {"type": "keyword"}
                    }
                }
            }
        }
    }
    
    try:
        if es.indices.exists(index=PCAP_INDEX):
            es.indices.delete(index=PCAP_INDEX)
            print(f"✓ Deleted old index '{PCAP_INDEX}'")
        
        es.indices.create(index=PCAP_INDEX, body=mapping)
        print(f"✓ Index '{PCAP_INDEX}' created successfully with correct mapping")
    except Exception as e:
        print(f"✗ Error creating index: {e}")

def index_pcap_analysis(pcap_id, pcap_filename, external_ips, internal_connections=None):
    from datetime import datetime
    import math

    def _clean_optional_text(value):
        text = str(value).strip() if value is not None else ''
        if not text or text in {'-', '—', 'n/a', 'unknown'}:
            return None
        return text

    def _clean_lat_lon(lat_value, lon_value):
        try:
            lat = float(lat_value)
            lon = float(lon_value)
        except (TypeError, ValueError):
            return None, None

        if not (math.isfinite(lat) and math.isfinite(lon)):
            return None, None

        # 0,0 is placeholder/missing geolocation in our flow.
        if lat == 0.0 and lon == 0.0:
            return None, None

        return lat, lon

    formatted_ips = []
    for ip_obj in external_ips:
        formatted_ip = dict(ip_obj)

        lat, lon = _clean_lat_lon(ip_obj.get('latitude'), ip_obj.get('longitude'))
        formatted_ip['latitude'] = lat
        formatted_ip['longitude'] = lon
        formatted_ip['country'] = _clean_optional_text(ip_obj.get('country'))
        formatted_ip['city'] = _clean_optional_text(ip_obj.get('city'))
        formatted_ip['isp'] = _clean_optional_text(ip_obj.get('isp'))

        if lat is not None and lon is not None:
            formatted_ip['location'] = {
                'lat': lat,
                'lon': lon
            }

        formatted_ips.append(formatted_ip)
    
    doc = {
        "pcap_id": pcap_id,
        "pcap_filename": pcap_filename,
        "analysis_timestamp": datetime.utcnow().isoformat(),
        "external_ips": formatted_ips,
        "internal_connections": internal_connections or []
    }
    try:   
        response = es.index(index=PCAP_INDEX, id=pcap_id, body=doc)
        print(f"✓ Indexed pcap '{pcap_id}': {response}")
        return response
    except Exception as e:
        print(f"✗ Error indexing document: {e}")
        return None

def get_pcap_analysis(pcap_id):
    try:
        response = es.get(index=PCAP_INDEX, id=pcap_id)
        return response['_source']
    except NotFoundError:
        print(f"✗ No analysis found for pcap_id: {pcap_id}")
        return None
    except Exception as e:
        print(f"✗ Error retrieving document: {e}")
        return None

def search_pcap_by_external_ip(ip_address):
    query = {
        "query": {
            "nested": {
                "path": "external_ips",
                "query": {
                    "match": {
                        "external_ips.ip": ip_address
                    }
                }
            }
        }
    }
    
    try:
        response = es.search(index=PCAP_INDEX, body=query, size=100)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error searching: {e}")
        return []

def search_pcap_by_country(country):
    query = {
        "query": {
            "nested": {
                "path": "external_ips",
                "query": {
                    "match": {
                        "external_ips.country": country
                    }
                }
            }
        }
    }
    
    try:
        response = es.search(index=PCAP_INDEX, body=query, size=100)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error searching: {e}")
        return []

def search_pcap_by_isp(isp):
    query = {
        "query": {
            "nested": {
                "path": "external_ips",
                "query": {
                    "match": {
                        "external_ips.isp": isp
                    }
                }
            }
        }
    }
    
    try:
        response = es.search(index=PCAP_INDEX, body=query, size=100)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error searching: {e}")
        return []


def get_external_connections_for_internal_ip(internal_ip, pcap_id=None, max_results=50):
    if not internal_ip:
        return []

    query = {"query": {"match_all": {}}}
    if pcap_id:
        query = {"query": {"term": {"pcap_id": str(pcap_id)}}}

    try:
        response = es.search(index=PCAP_INDEX, body=query, size=1000)
    except Exception as e:
        print(f"✗ Error searching internal IP connections: {e}")
        return []

    matches = []
    target_ip = str(internal_ip)

    for hit in response.get('hits', {}).get('hits', []):
        source = hit.get('_source', {}) if isinstance(hit, dict) else {}
        doc_pcap_id = source.get('pcap_id')
        doc_file_name = source.get('pcap_filename')

        for external in source.get('external_ips', []) or []:
            ext_ip = external.get('ip')
            ext_packet_count = external.get('packet_count')
            country = external.get('country')
            city = external.get('city')
            latitude = external.get('latitude')
            longitude = external.get('longitude')
            isp = external.get('isp')

            for internal in external.get('internal_ips', []) or []:
                if str(internal.get('ip')) != target_ip:
                    continue

                matches.append({
                    'pcap_id': doc_pcap_id,
                    'pcap_filename': doc_file_name,
                    'internal_ip': target_ip,
                    'internal_packet_count': internal.get('packet_count', 0),
                    'external_ip': ext_ip,
                    'external_packet_count': ext_packet_count,
                    'peer_type': 'external',
                    'country': country,
                    'city': city,
                    'latitude': latitude,
                    'longitude': longitude,
                    'isp': isp,
                })

        for record in source.get('internal_connections', []) or []:
            if str(record.get('internal_ip')) != target_ip:
                continue

            matches.append({
                'pcap_id': doc_pcap_id,
                'pcap_filename': doc_file_name,
                'internal_ip': target_ip,
                'internal_packet_count': record.get('packet_count', 0),
                'external_ip': record.get('connected_ip'),
                'external_packet_count': record.get('packet_count', 0),
                'peer_type': record.get('connection_type') or 'internal',
                'country': None,
                'city': None,
                'latitude': None,
                'longitude': None,
                'isp': None,
            })

    matches.sort(key=lambda item: int(item.get('internal_packet_count') or 0), reverse=True)
    return matches[:max_results]

def get_all_pcap_analyses():
    query = {"query": {"match_all": {}}}
    
    try:
        response = es.search(index=PCAP_INDEX, body=query, size=1000)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error retrieving all analyses: {e}")
        return []

def delete_pcap_analysis(pcap_id):
    try:
        response = es.delete(index=PCAP_INDEX, id=pcap_id)
        print(f"✓ Deleted pcap '{pcap_id}': {response}")
        return response
    except NotFoundError:
        print(f"✗ No analysis found for pcap_id: {pcap_id}")
        return None
    except Exception as e:
        print(f"✗ Error deleting document: {e}")
        return None

if __name__ == "__main__":
    print("Elasticsearch Connection Status:")
    try:
        health = es.cluster.health()
        print(f"✓ Cluster Health: {health['status']}")
    except Exception as e:
        print(f"✗ Connection failed: {e}")
    create_pcap_index()
