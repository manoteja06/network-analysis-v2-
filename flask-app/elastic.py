from elasticsearch import Elasticsearch
from elasticsearch.exceptions import NotFoundError
import json


es = Elasticsearch(
    "https://localhost:9200",
    api_key='api-key',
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

def index_pcap_analysis(pcap_id, pcap_filename, external_ips):
    from datetime import datetime
    import math
    formatted_ips = []
    for ip_obj in external_ips:
        formatted_ip = dict(ip_obj)
        if 'latitude' in ip_obj and 'longitude' in ip_obj:
            lat = ip_obj['latitude']
            lon = ip_obj['longitude']
            if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and math.isfinite(lat) and math.isfinite(lon):
                formatted_ip['location'] = {
                    'lat': lat,
                    'lon': lon
                }
        formatted_ips.append(formatted_ip)
    
    doc = {
        "pcap_id": pcap_id,
        "pcap_filename": pcap_filename,
        "analysis_timestamp": datetime.utcnow().isoformat(),
        "external_ips": formatted_ips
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
