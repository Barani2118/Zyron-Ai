"""Create or promote an initial administrator user in MySQL."""

import argparse
import getpass
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.extensions import db
from app.models.user import User
from app.security.authentication import hash_password
from app.security.input_validation import validate_email, validate_password_strength


def main() -> int:
    parser = argparse.ArgumentParser(description="Initialize Zyron-AI administrator account.")
    parser.add_argument("--name", required=True, help="Full name")
    parser.add_argument("--email", required=True, help="Email address")
    parser.add_argument("--password", required=False, help="Account password (prompts if omitted)")
    args = parser.parse_args()

    email = validate_email(args.email)
    password = args.password or getpass.getpass("Enter admin password: ")
    validate_password_strength(password)

    app = create_app()
    with app.app_context():
        user = User.query.filter_by(email=email).first()
        if user:
            user.full_name = args.name.strip()
            user.password_hash = hash_password(password)
            user.role = "admin"
            user.is_active = True
            print(f"Updated existing user '{email}' to admin.")
        else:
            user = User(
                full_name=args.name.strip(),
                email=email,
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
                email_verified=True,
            )
            db.session.add(user)
            print(f"Created admin user '{email}'.")
        db.session.commit()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
