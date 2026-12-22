"""Create the Zyron-AI MySQL 8.x database if missing and initialize all schema tables."""

import os
import sys
from pathlib import Path

import pymysql
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

load_dotenv(BACKEND_DIR / ".env")


def main() -> int:
    host = os.getenv("MYSQL_HOST", "localhost")
    port = int(os.getenv("MYSQL_PORT", "3306"))
    user = os.getenv("MYSQL_USER", "root")
    password = os.getenv("MYSQL_PASSWORD", "")
    database = os.getenv("MYSQL_DATABASE", "zyron_ai")

    print(f"Connecting to MySQL at {host}:{port} as '{user}'...")
    conn = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4")
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{database}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
            )
        conn.commit()
        print(f"Database '{database}' verified/created.")
    finally:
        conn.close()

    from app import create_app
    from app.extensions import db

    app = create_app()
    with app.app_context():
        db.create_all()
        print("All SQLAlchemy tables created/verified in MySQL.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
