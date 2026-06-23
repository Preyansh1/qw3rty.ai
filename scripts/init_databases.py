import os
import sys
from dotenv import load_dotenv
import psycopg2
from qdrant_client import QdrantClient
from qdrant_client.http import models

# Load environment variables
load_dotenv()

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = os.getenv("DB_PORT", "5432")
DB_NAME = os.getenv("DB_NAME", "qw3rty_prod")
DB_USER = os.getenv("DB_USER", "qw3rty_admin")
DB_PASSWORD = os.getenv("DB_PASSWORD", "super_secure_pass_2026")

QDRANT_HOST = os.getenv("QDRANT_HOST", "localhost")
QDRANT_PORT = os.getenv("QDRANT_PORT", "6333")

def init_postgres():
    print("Connecting to PostgreSQL...")
    conn = None
    try:
        conn = psycopg2.connect(
            host=DB_HOST,
            port=DB_PORT,
            database=DB_NAME,
            user=DB_USER,
            password=DB_PASSWORD
        )
        cur = conn.cursor()
        print("Reading schema init_db.sql...")
        schema_path = os.path.join(os.path.dirname(__file__), "init_db.sql")
        with open(schema_path, "r") as f:
            schema_sql = f.read()
        
        print("Executing schema...")
        cur.execute(schema_sql)
        conn.commit()
        print("PostgreSQL tables and indexes successfully initialized!")
        cur.close()
    except Exception as e:
        print(f"Error initializing PostgreSQL: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        if conn:
            conn.close()

def init_qdrant():
    print("Connecting to Qdrant...")
    try:
        client = QdrantClient(host=QDRANT_HOST, port=int(QDRANT_PORT))
        
        # Threat Knowledge and Agent Memory collections
        # Vector size 1536 is standard for OpenAI text-embedding-3-small
        collections = [
            "threat_knowledge",
            "agent_memory",
            "target_context",
            "vulnerability_embeddings",
            "audit_embeddings",
            "source_code_embeddings",
            "network_traffic_embeddings",
            "iam_policy_embeddings",
            "osint_recon_embeddings",
            "incident_playbook_embeddings",
            "deception_signatures_embeddings",
            "product_documentation_embeddings"
        ]
        for col in collections:
            print(f"Checking collection '{col}'...")
            exists = False
            try:
                client.get_collection(col)
                exists = True
                print(f"Collection '{col}' already exists.")
            except Exception:
                pass
            
            if not exists:
                print(f"Creating Qdrant collection '{col}'...")
                client.create_collection(
                    collection_name=col,
                    vectors_config=models.VectorParams(
                        size=1536,
                        distance=models.Distance.COSINE
                    )
                )
                print(f"Collection '{col}' successfully created!")
        
        print("Qdrant databases successfully initialized!")
    except Exception as e:
        print(f"Error initializing Qdrant: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    init_postgres()
    print("-" * 40)
    init_qdrant()
