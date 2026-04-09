from elasticsearch import Elasticsearch

es = Elasticsearch("https://localhost:9200", 
                   api_key='api-key',
                   verify_certs=False)

print(es.cluster.health())
