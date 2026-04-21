from elasticsearch import Elasticsearch
from elasticsearch.exceptions import NotFoundError
import json
import re


es = Elasticsearch(
    "https://localhost:9200",
    api_key='NXR2SHFaMEJfNmhVUFhfOU5VWFE6Uzc3RTRxSGxUT3lCSEpPVmxaR0taQQ==',
    verify_certs=False
)

IP_DETAILS_INDEX = "ip-details"
DNS_INDEX = "dns"
METADATA_INDEX = "metadata"

def _file_doc_id(file_id):
    text = str(file_id or '').strip()
    if not text:
        return text

    # Accept either raw file_id (e.g., 763cf492) or prefixed file name (e.g., 763cf492_sample.pcap).
    prefix, sep, _ = text.partition('_')
    if sep and re.fullmatch(r'[0-9a-fA-F]{8}', prefix):
        return prefix.lower()
    return text

def _pcap_doc_id(pcap_id):
    return _file_doc_id(pcap_id)

def create_ip_details_index():
    mapping = {
        "mappings": {
            "properties": {
                "doc_kind": {"type": "keyword"},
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
                },
                "internal_connections": {
                    "type": "nested",
                    "properties": {
                        "internal_ip": {"type": "ip"},
                        "connected_ip": {"type": "ip"},
                        "packet_count": {"type": "integer"},
                        "connection_type": {"type": "keyword"}
                    }
                },
                "ip": {"type": "ip"},
                "last_updated": {"type": "date"},
                "reverse_dns": {
                    "properties": {
                        "status": {"type": "keyword"},
                        "name": {"type": "keyword"}
                    }
                },
                "geo": {
                    "properties": {
                        "country": {"type": "keyword"},
                        "city": {"type": "keyword"},
                        "latitude": {"type": "double"},
                        "longitude": {"type": "double"},
                        "isp": {"type": "text"},
                        "asn": {"type": "keyword"},
                        "asn_registry": {"type": "keyword"}
                    }
                },
                "network": {
                    "properties": {
                        "owner": {"type": "text"},
                        "asn": {"type": "keyword"},
                        "cidr": {"type": "keyword"},
                        "assigned": {"type": "date", "ignore_malformed": True},
                        "country": {"type": "keyword"},
                        "connected_internal_ips": {
                            "type": "nested",
                            "properties": {
                                "ip": {"type": "ip"},
                                "packet_count": {"type": "integer"}
                            }
                        }
                    }
                },
                "domain": {
                    "properties": {
                        "website": {"type": "keyword"},
                        "domain": {"type": "keyword"},
                        "tld": {"type": "keyword"},
                        "tld_type": {"type": "keyword"},
                        "registrar": {"type": "text"},
                        "whois_status": {"type": "keyword"}
                    }
                },
                "dnsbl": {
                    "properties": {
                        "status": {"type": "keyword"},
                        "listed": {"type": "boolean"},
                        "total_listings": {"type": "integer"},
                        "providers": {
                            "type": "nested",
                            "properties": {
                                "provider": {"type": "keyword"},
                                "response": {"type": "keyword"}
                            }
                        }
                    }
                },
                "whois": {
                    "properties": {
                        "status": {"type": "keyword"},
                        "asn": {"type": "keyword"},
                        "asn_description": {"type": "text"},
                        "asn_registry": {"type": "keyword"},
                        "network_name": {"type": "keyword"},
                        "cidr": {"type": "keyword"},
                        "country": {"type": "keyword"},
                        "city": {"type": "keyword"},
                        "assigned": {"type": "date", "ignore_malformed": True}
                    }
                },
                "nmap": {
                    "properties": {
                        "hostname": {"type": "keyword"},
                        "hostnames": {"type": "keyword"},
                        "os": {"type": "text"},
                        "open_ports": {"type": "keyword"},
                        "filtered_ports": {"type": "keyword"},
                        "status": {"type": "keyword"},
                        "services": {
                            "type": "nested",
                            "properties": {
                                "port": {"type": "integer"},
                                "protocol": {"type": "keyword"},
                                "service": {"type": "keyword"},
                                "product": {"type": "text"},
                                "version": {"type": "text"},
                                "cpe": {"type": "keyword"},
                                "state": {"type": "keyword"}
                            }
                        }
                    }
                },
                "pcap_refs": {
                    "type": "nested",
                    "properties": {
                        "pcap_id": {"type": "keyword"},
                        "pcap_filename": {"type": "text"}
                    }
                }
            }
        }
    }

    try:
        if es.indices.exists(index=IP_DETAILS_INDEX):
            print(f"✓ Index '{IP_DETAILS_INDEX}' already exists")
            return

        es.indices.create(index=IP_DETAILS_INDEX, body=mapping)
        print(f"✓ Index '{IP_DETAILS_INDEX}' created successfully")
    except Exception as e:
        print(f"✗ Error creating ip-details index: {e}")


def create_dns_index():
    mapping = {
        "mappings": {
            "properties": {
                "doc_kind": {"type": "keyword"},
                "pcap_id": {"type": "keyword"},
                "pcap_filename": {"type": "text"},
                "last_updated": {"type": "date"},
                "dns_queries": {
                    "type": "nested",
                    "properties": {
                        "domain": {"type": "keyword"},
                        "record_type": {"type": "keyword"},
                        "timestamp": {"type": "double", "ignore_malformed": True}
                    }
                },
                "domains_identified": {
                    "type": "nested",
                    "properties": {
                        "domain": {"type": "keyword"},
                        "reason": {"type": "text"}
                    }
                },
                "urls_identified": {
                    "type": "nested",
                    "properties": {
                        "url": {"type": "text"},
                        "method": {"type": "keyword"},
                        "purpose": {"type": "text"}
                    }
                },
                "dns_domains": {
                    "type": "nested",
                    "properties": {
                        "label": {"type": "keyword"},
                        "value": {"type": "integer"}
                    }
                },
                "url_domains": {
                    "type": "nested",
                    "properties": {
                        "label": {"type": "keyword"},
                        "value": {"type": "integer"}
                    }
                },
                "ssl_servers": {
                    "type": "nested",
                    "properties": {
                        "label": {"type": "keyword"},
                        "value": {"type": "integer"}
                    }
                }
            }
        }
    }

    try:
        if es.indices.exists(index=DNS_INDEX):
            print(f"✓ Index '{DNS_INDEX}' already exists")
            return

        es.indices.create(index=DNS_INDEX, body=mapping)
        print(f"✓ Index '{DNS_INDEX}' created successfully")
    except Exception as e:
        print(f"✗ Error creating dns index: {e}")


def create_metadata_index():
    mapping = {
        "mappings": {
            "properties": {
                "doc_kind": {"type": "keyword"},
                "file_id": {"type": "keyword"},
                "file_name": {"type": "text"},
                "last_updated": {"type": "date"},
                "capture_summary": {
                    "properties": {
                        "file_name": {"type": "text"},
                        "pcap_packets": {"type": "long"},
                        "connections": {"type": "integer"},
                        "bytes_kb": {"type": "double"},
                        "duration_seconds": {"type": "double"},
                        "start_utc": {"type": "date", "ignore_malformed": True},
                        "end_utc": {"type": "date", "ignore_malformed": True},
                        "infected_host": {"type": "ip", "ignore_malformed": True},
                        "hostname": {"type": "keyword"}
                    }
                },
                "network_traffic_breakdown": {
                    "properties": {
                        "transport": {
                            "type": "nested",
                            "properties": {
                                "label": {"type": "keyword"},
                                "value": {"type": "integer"}
                            }
                        },
                        "application": {
                            "type": "nested",
                            "properties": {
                                "label": {"type": "keyword"},
                                "value": {"type": "integer"}
                            }
                        },
                        "direction": {
                            "type": "nested",
                            "properties": {
                                "label": {"type": "keyword"},
                                "value": {"type": "integer"}
                            }
                        },
                        "dns_ref": {
                            "properties": {
                                "index": {"type": "keyword"},
                                "doc_id": {"type": "keyword"}
                            }
                        }
                    }
                },
                "protocols": {
                    "type": "nested",
                    "properties": {
                        "protocol": {"type": "keyword"},
                        "packet_count": {"type": "integer"}
                    }
                },
                "ports": {
                    "type": "nested",
                    "properties": {
                        "port": {"type": "keyword"},
                        "protocol": {"type": "keyword"},
                        "usage": {"type": "integer"}
                    }
                },
                "user_agents": {
                    "type": "nested",
                    "properties": {
                        "user_agent": {"type": "text"}
                    }
                },
                "ftp_session": {
                    "properties": {
                        "source_ip": {"type": "ip", "ignore_malformed": True},
                        "destination_ip": {"type": "ip", "ignore_malformed": True},
                        "port": {"type": "keyword"},
                        "server_banner": {"type": "text"},
                        "username": {"type": "keyword"},
                        "password": {"type": "keyword"},
                        "command": {"type": "keyword"},
                        "file_transferred": {"type": "keyword"},
                        "data_channel": {"type": "keyword"},
                        "data_type": {"type": "keyword"}
                    }
                }
            }
        }
    }

    try:
        if es.indices.exists(index=METADATA_INDEX):
            print(f"✓ Index '{METADATA_INDEX}' already exists")
            return

        es.indices.create(index=METADATA_INDEX, body=mapping)
        print(f"✓ Index '{METADATA_INDEX}' created successfully")
    except Exception as e:
        print(f"✗ Error creating metadata index: {e}")


def index_dns_activity(pcap_id, pcap_filename, dns_queries=None, domains_identified=None, urls_identified=None, dns_domains=None, url_domains=None, ssl_servers=None):
    from datetime import datetime

    normalized_id = _file_doc_id(pcap_id)

    doc = {
        'doc_kind': 'dns',
        'pcap_id': normalized_id,
        'pcap_filename': pcap_filename,
        'last_updated': datetime.utcnow().isoformat(),
        'dns_queries': list(dns_queries or []),
        'domains_identified': list(domains_identified or []),
        'urls_identified': list(urls_identified or []),
        'dns_domains': list(dns_domains or []),
        'url_domains': list(url_domains or []),
        'ssl_servers': list(ssl_servers or []),
    }

    try:
        return es.index(index=DNS_INDEX, id=normalized_id, body=doc)
    except Exception as e:
        print(f"✗ Error indexing dns activity: {e}")
        return None


def index_metadata(file_id, file_name, metadata_payload):
    from datetime import datetime

    normalized_id = _file_doc_id(file_id)
    doc = dict(metadata_payload or {})
    doc['doc_kind'] = 'metadata'
    doc['file_id'] = normalized_id
    doc['file_name'] = file_name
    doc['last_updated'] = datetime.utcnow().isoformat()

    try:
        return es.index(index=METADATA_INDEX, id=normalized_id, body=doc)
    except Exception as e:
        print(f"✗ Error indexing metadata: {e}")
        return None


def get_metadata(file_id):
    normalized_id = _file_doc_id(file_id)
    if not normalized_id:
        return None

    try:
        response = es.get(index=METADATA_INDEX, id=normalized_id)
        source = response.get('_source') or {}
        if source.get('doc_kind') == 'metadata':
            return source
        return None
    except NotFoundError:
        return None
    except Exception as e:
        print(f"✗ Error retrieving metadata document: {e}")
        return None


def get_dns_activity(file_id):
    normalized_id = _file_doc_id(file_id)
    if not normalized_id:
        return None

    try:
        response = es.get(index=DNS_INDEX, id=normalized_id)
        source = response.get('_source') or {}
        if source.get('doc_kind') == 'dns':
            return source
        return None
    except NotFoundError:
        return None
    except Exception as e:
        print(f"✗ Error retrieving dns document: {e}")
        return None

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
        "doc_kind": "pcap",
        "pcap_id": pcap_id,
        "pcap_filename": pcap_filename,
        "analysis_timestamp": datetime.utcnow().isoformat(),
        "external_ips": formatted_ips,
        "internal_connections": internal_connections or []
    }
    try:   
        response = es.index(index=IP_DETAILS_INDEX, id=_pcap_doc_id(pcap_id), body=doc)
        print(f"✓ Indexed pcap '{pcap_id}': {response}")
        return response
    except Exception as e:
        print(f"✗ Error indexing document: {e}")
        return None

def get_pcap_analysis(pcap_id):
    try:
        response = es.get(index=IP_DETAILS_INDEX, id=_pcap_doc_id(pcap_id))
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
            "bool": {
                "filter": [
                    {"term": {"doc_kind": "pcap"}},
                    {
                        "nested": {
                            "path": "external_ips",
                            "query": {
                                "match": {
                                    "external_ips.ip": ip_address
                                }
                            }
                        }
                    }
                ]
            }
        }
    }
    
    try:
        response = es.search(index=IP_DETAILS_INDEX, body=query, size=100)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error searching: {e}")
        return []

def search_pcap_by_country(country):
    query = {
        "query": {
            "bool": {
                "filter": [
                    {"term": {"doc_kind": "pcap"}},
                    {
                        "nested": {
                            "path": "external_ips",
                            "query": {
                                "match": {
                                    "external_ips.country": country
                                }
                            }
                        }
                    }
                ]
            }
        }
    }
    
    try:
        response = es.search(index=IP_DETAILS_INDEX, body=query, size=100)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error searching: {e}")
        return []

def search_pcap_by_isp(isp):
    query = {
        "query": {
            "bool": {
                "filter": [
                    {"term": {"doc_kind": "pcap"}},
                    {
                        "nested": {
                            "path": "external_ips",
                            "query": {
                                "match": {
                                    "external_ips.isp": isp
                                }
                            }
                        }
                    }
                ]
            }
        }
    }
    
    try:
        response = es.search(index=IP_DETAILS_INDEX, body=query, size=100)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error searching: {e}")
        return []


def get_external_connections_for_internal_ip(internal_ip, pcap_id=None, max_results=50):
    if not internal_ip:
        return []

    query = {"query": {"term": {"doc_kind": "pcap"}}}
    if pcap_id:
        query = {
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"doc_kind": "pcap"}},
                        {"term": {"pcap_id": str(pcap_id)}}
                    ]
                }
            }
        }

    try:
        response = es.search(index=IP_DETAILS_INDEX, body=query, size=1000)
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
    query = {"query": {"term": {"doc_kind": "pcap"}}}
    
    try:
        response = es.search(index=IP_DETAILS_INDEX, body=query, size=1000)
        return [hit['_source'] for hit in response['hits']['hits']]
    except Exception as e:
        print(f"✗ Error retrieving all analyses: {e}")
        return []

def delete_pcap_analysis(pcap_id):
    try:
        response = es.delete(index=IP_DETAILS_INDEX, id=_pcap_doc_id(pcap_id))
        print(f"✓ Deleted pcap '{pcap_id}': {response}")
        return response
    except NotFoundError:
        print(f"✗ No analysis found for pcap_id: {pcap_id}")
        return None
    except Exception as e:
        print(f"✗ Error deleting document: {e}")
        return None


def get_connected_internal_ips_for_external_ip(external_ip, pcap_id=None):
    external_ip = str(external_ip or '').strip()
    if not external_ip:
        return []

    if pcap_id:
        docs = [get_pcap_analysis(str(pcap_id))]
    else:
        docs = search_pcap_by_external_ip(external_ip)

    counts = {}
    for doc in docs:
        if not isinstance(doc, dict):
            continue

        for ext in (doc.get('external_ips') or []):
            if str(ext.get('ip') or '') != external_ip:
                continue
            for internal in (ext.get('internal_ips') or []):
                internal_ip = str(internal.get('ip') or '').strip()
                if not internal_ip:
                    continue
                packet_count = int(internal.get('packet_count') or 0)
                counts[internal_ip] = counts.get(internal_ip, 0) + packet_count

    rows = [{'ip': ip, 'packet_count': count} for ip, count in counts.items()]
    rows.sort(key=lambda item: int(item.get('packet_count') or 0), reverse=True)
    return rows


def index_ip_details(ip, payload, pcap_refs=None):
    from datetime import datetime

    doc = dict(payload or {})
    doc['doc_kind'] = 'ip'
    doc['ip'] = ip
    doc['last_updated'] = datetime.utcnow().isoformat()
    doc['pcap_refs'] = list(pcap_refs or [])

    try:
        return es.index(index=IP_DETAILS_INDEX, id=str(ip), body=doc)
    except Exception as e:
        print(f"✗ Error indexing ip-details document: {e}")
        return None


def get_ip_details(ip):
    try:
        response = es.get(index=IP_DETAILS_INDEX, id=str(ip))
        source = response.get('_source') or {}
        if source.get('doc_kind') == 'ip':
            return source
        return None
    except NotFoundError:
        return None
    except Exception as e:
        print(f"✗ Error retrieving ip-details document: {e}")
        return None

if __name__ == "__main__":
    print("Elasticsearch Connection Status:")
    try:
        health = es.cluster.health()
        print(f"✓ Cluster Health: {health['status']}")
    except Exception as e:
        print(f"✗ Connection failed: {e}")
    create_ip_details_index()
