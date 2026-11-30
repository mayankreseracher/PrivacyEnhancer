"""
Publishes a GitHub Release and uploads all cross-platform release assets
using the GitHub REST API (zero third-party action or gh CLI dependencies).
"""

import os
import sys
import json
import urllib.request
import urllib.error
import urllib.parse


def api_request(method: str, url: str, token: str, payload=None, raw_bytes: bytes = None, content_type: str = "application/json"):
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "TrackerControl-Release-Publisher",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = content_type
    elif raw_bytes is not None:
        data = raw_bytes
        headers["Content-Type"] = content_type
        headers["Content-Length"] = str(len(raw_bytes))

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        return e.code, {"error": err_body}


def main():
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    tag = os.environ.get("GITHUB_REF_NAME", "").strip()
    artifacts_dir = sys.argv[1] if len(sys.argv) > 1 else "release-artifacts"

    if not token or not repo or not tag:
        print("Error: GITHUB_TOKEN, GITHUB_REPOSITORY, and GITHUB_REF_NAME must be set.", file=sys.stderr)
        sys.exit(1)

    base_api = f"https://api.github.com/repos/{repo}"

    # 1. Look up existing release for tag (including drafts)
    release = None
    status, data = api_request("GET", f"{base_api}/releases/tags/{urllib.parse.quote(tag)}", token)
    if status == 200:
        release = data
    else:
        status_list, list_data = api_request("GET", f"{base_api}/releases?per_page=30", token)
        if status_list == 200 and isinstance(list_data, list):
            for r in list_data:
                if r.get("tag_name") == tag:
                    release = r
                    break

    # 2. Create release as draft if not found (published atomically after uploads finish)
    if not release:
        print(f"[+] Creating GitHub Release for {tag}...")
        status, data = api_request(
            "POST",
            f"{base_api}/releases",
            token,
            payload={
                "tag_name": tag,
                "name": f"TrackerControl PC {tag} — Sovereign Edition",
                "draft": True,
                "prerelease": False,
                "generate_release_notes": True,
            },
        )
        if status not in (200, 201):
            print(f"[!] Failed to create release ({status}): {data}", file=sys.stderr)
            sys.exit(1)
        release = data
    else:
        print(f"[+] Updating existing GitHub Release id={release.get('id')} (draft={release.get('draft')}) for {tag}...")

    upload_url_template = release["upload_url"]
    upload_base = upload_url_template.split("{")[0]
    existing_assets = {a["name"]: a["id"] for a in release.get("assets", [])}

    # 3. Collect unique files from artifacts directory
    files_to_upload = []
    seen_names = set()
    for root, _, filenames in os.walk(artifacts_dir):
        for fname in sorted(filenames):
            fpath = os.path.join(root, fname)
            if fname in seen_names:
                print(f"[!] Skipping duplicate filename: {fpath}")
                continue
            seen_names.add(fname)
            files_to_upload.append((fname, fpath))

    if not files_to_upload:
        print(f"[!] No artifact files found under {artifacts_dir}", file=sys.stderr)
        sys.exit(1)

    # 4. Upload assets (replacing any existing asset with same filename)
    for fname, fpath in sorted(files_to_upload):
        if fname in existing_assets:
            asset_id = existing_assets[fname]
            print(f"  -> Removing old asset {fname} (id={asset_id})")
            api_request("DELETE", f"{base_api}/releases/assets/{asset_id}", token)

        with open(fpath, "rb") as f:
            raw = f.read()

        target_url = f"{upload_base}?name={urllib.parse.quote(fname)}"
        print(f"  -> Uploading {fname} ({len(raw)} bytes)...")
        up_status, up_data = api_request("POST", target_url, token, raw_bytes=raw, content_type="application/octet-stream")
        if up_status not in (200, 201):
            print(f"[!] Failed to upload {fname} ({up_status}): {up_data}", file=sys.stderr)
            sys.exit(1)

    # 5. Ensure release is published (draft=False) and metadata is up to date
    pub_status, pub_data = api_request(
        "PATCH",
        f"{base_api}/releases/{release['id']}",
        token,
        payload={
            "tag_name": tag,
            "name": f"TrackerControl PC {tag} — Sovereign Edition",
            "draft": False,
            "prerelease": False,
        },
    )
    if pub_status not in (200, 201):
        print(f"[!] Failed to publish release ({pub_status}): {pub_data}", file=sys.stderr)
        sys.exit(1)

    print(f"[+] Successfully published release: {pub_data.get('html_url') or release.get('html_url')}")


if __name__ == "__main__":
    main()
