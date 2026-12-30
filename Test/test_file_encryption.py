"""AES-256-GCM local file test; browser Web Crypto has its own test script."""

from file_demo import run_file_demo


if __name__ == "__main__":
    run_file_demo(
        "Local AES-256-GCM file encryption; reads the complete file into memory.",
        "local-demo:file:v1",
        b"These are the contents of a private attachment.\n",
    )
