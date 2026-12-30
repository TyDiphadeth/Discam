"""Encrypt a backup file, independently of clients' E2EE content keys."""

from file_demo import run_file_demo


if __name__ == "__main__":
    run_file_demo(
        "AES-256-GCM backup-file test; does not configure database or volume encryption.",
        "local-demo:database-backup:v1",
        b'-- SAMPLE SQL backup; not an actual PostgreSQL export\n'
        b'CREATE TABLE communities (id integer, name text);\n'
        b"INSERT INTO communities VALUES (1, 'Friends');\n",
    )
