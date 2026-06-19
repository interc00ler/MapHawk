#!/usr/bin/env python3
"""
Reconstructs original frontend source code from JavaScript sourcemap (.map)
files, and optionally scans the reconstructed output for hardcoded secrets
and credentials using a regular expression.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
import urllib.error
from typing import List, Optional, Pattern


# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

# ANSI escape codes used for colored console output.
ANSI_RED = "\033[91m"
ANSI_GREEN = "\033[92m"
ANSI_YELLOW = "\033[93m"
ANSI_BOLD = "\033[1m"
ANSI_CYAN = "\033[96m"
ANSI_RESET = "\033[0m"

# Directories that are always skipped when scanning for secrets.
EXCLUDED_DIRS = {"node_modules"}

# Default output directory used when none is provided via -o/--output.
DEFAULT_OUTPUT_DIR = "reconstructed"

# Directory where downloaded .map files are stored.
MAP_FILES_DIR = "map_files"

# Default regex pattern used to detect common secret/credential key names.
DEFAULT_SECRET_PATTERN = (
    r"(access_key|access_token|admin_pass|admin_user|algolia_admin_key|algolia_api_key|"
    r"alias_pass|alicloud_access_key|amazon_secret_access_key|amazonaws|ansible_vault_password|"
    r"aos_key|api_key|api_key_secret|api_key_sid|api_secret|api\.googlemaps AIza|apidocs|apikey|"
    r"apiSecret|app_debug|app_id|app_key|app_log_level|app_secret|appkey|appkeysecret|"
    r"application_key|appsecret|appspot|auth_token|authorizationToken|authsecret|aws_access|"
    r"aws_access_key_id|aws_bucket|aws_key|aws_secret|aws_secret_key|aws_token|AWSSecretKey|"
    r"b2_app_key|bashrc password|bintray_apikey|bintray_gpg_password|bintray_key|bintraykey|"
    r"bluemix_api_key|bluemix_pass|browserstack_access_key|bucket_password|"
    r"bucketeer_aws_access_key_id|bucketeer_aws_secret_access_key|built_branch_deploy_key|"
    r"bx_password|cache_driver|cache_s3_secret_key|cattle_access_key|cattle_secret_key|"
    r"certificate_password|ci_deploy_password|client_secret|client_zpk_secret_key|"
    r"clojars_password|cloud_api_key|cloud_watch_aws_access_key|cloudant_password|"
    r"cloudflare_api_key|cloudflare_auth_key|cloudinary_api_secret|cloudinary_name|codecov_token|"
    r"config|conn\.login|connectionstring|consumer_key|consumer_secret|credentials|"
    r"cypress_record_key|database_password|database_schema_test|datadog_api_key|datadog_app_key|"
    r"db_password|db_server|db_username|dbpasswd|dbpassword|dbuser|deploy_password|"
    r"digitalocean_ssh_key_body|digitalocean_ssh_key_ids|docker_hub_password|docker_key|"
    r"docker_pass|docker_passwd|docker_password|apikey|dockerhub_password|dockerhubpassword|"
    r"dot-files|dotfiles|droplet_travis_password|dynamoaccesskeyid|dynamosecretaccesskey|"
    r"elastica_host|elastica_port|elasticsearch_password|encryption_key|encryption_password|"
    r"heroku_api_key|sonatype_password|awssecretkey)"
)


# Regex patterns used to detect comments across common languages.
# Each tuple is (label, pattern_string).
#
# Strategy for multi-line delimiters (/* */ and <!-- -->):
#   We capture the full comment when it opens and closes on the same line,
#   and also capture "dangling" openers/closers so no line is silently skipped.
#
COMMENT_PATTERNS = [
    # // single-line  (JS, TS, Java, C, C++, Go, Rust, Swift, Kotlin…)
    ("//",        r"//.*"),
    # # single-line   (Python, Ruby, Shell, YAML, Dockerfile, Perl…)
    ("#",         r"#.*"),
    # {/* … */} JSX/TSX same line — must come before generic /* */ to take priority
    ("{/* */}",   r"\{/\*.*?\*/\}"),
    # {/* opener without closing */} on the same line
    ("{/*",       r"\{/\*(?!.*\*/\}).*"),
    # /** … */ JSDoc/JavaDoc same line — before generic /* */ so it takes priority
    ("/**",       r"/\*\*.*?\*/"),
    # /* … */ same line  (JS, TS, CSS, C, Java, Go…)
    ("/* */",     r"/\*.*?\*/"),
    # /* opener without a closing */ on the same line
    ("/*",        r"/\*(?!.*\*/).*"),
    # */ closer without an opener on the same line
    ("*/",        r"(?<!/\*).*\*/"),
    # <!-- … --> same line  (HTML, XML, SVG, Vue templates…)
    ("<!-- -->",  r"<!--.*?-->"),
    # <!-- opener without --> on the same line
    ("<!--",      r"<!--(?!.*-->).*"),
    # --> closer without <!-- on the same line
    ("-->",       r"(?<!--).*-->"),
]

# Combined pattern: any of the above, tried in order.
_COMMENT_PATTERN_STRING = "|".join(f"(?P<t{i}>{p})" for i, (_, p) in enumerate(COMMENT_PATTERNS))
COMMENT_REGEX: re.Pattern = re.compile(_COMMENT_PATTERN_STRING)


# --------------------------------------------------------------------------
# Sourcemap reconstruction
# --------------------------------------------------------------------------

def clean_source_path(raw_path: str) -> str:
    """Normalize a sourcemap entry path into a safe relative file path.

    Strips common sourcemap prefixes (e.g. ``webpack:///``) and neutralizes
    any ``..`` segments so reconstructed files can never escape the
    designated output directory.

    Args:
        raw_path: The raw path as it appears in the sourcemap's "sources" list.

    Returns:
        A sanitized, relative path safe to join with an output directory.
    """
    cleaned = raw_path
    for prefix in ("webpack:///", "webpack://", "/"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):]

    # Prevent path traversal outside the output directory.
    cleaned = cleaned.replace("..", "__")
    return cleaned


def reconstruct_from_sourcemap(map_file: str, output_dir: str) -> List[str]:
    """Reconstruct original source files from a single .map file.

    Reads the ``sources`` and ``sourcesContent`` fields of the sourcemap and
    writes each embedded source file to disk under ``output_dir``.

    Args:
        map_file: Path to the .map file to process.
        output_dir: Directory where reconstructed files will be written.

    Returns:
        A list of file paths that were successfully written.
    """
    written_files: List[str] = []

    try:
        with open(map_file, "r", encoding="utf-8") as f:
            sourcemap = json.load(f)
    except (json.JSONDecodeError, OSError) as error:
        print(f"[-] Failed to read '{map_file}': {error}")
        return written_files

    sources = sourcemap.get("sources", [])
    sources_content = sourcemap.get("sourcesContent", [])

    if not sources_content:
        print(f"[-] '{map_file}' has no sourcesContent (no embedded source code).")
        return written_files

    os.makedirs(output_dir, exist_ok=True)

    for source_path, content in zip(sources, sources_content):
        if content is None:
            print(f"[~] No content available for: {source_path}")
            continue

        clean_path = clean_source_path(source_path)
        out_path = os.path.join(output_dir, clean_path)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)

        with open(out_path, "w", encoding="utf-8") as f:
            f.write(content)

        written_files.append(out_path)
        print(f"[+] {out_path}")

    return written_files


def read_map_list(list_file: str) -> List[str]:
    """Read a text file containing one .map URL per line.

    Blank lines and lines starting with ``#`` are ignored, allowing the
    list file to contain comments.

    Args:
        list_file: Path to the text file with .map URLs.

    Returns:
        A list of .map URLs.
    """
    if not os.path.isfile(list_file):
        print(f"[-] List file '{list_file}' does not exist.")
        sys.exit(1)

    with open(list_file, "r", encoding="utf-8") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]


def download_map_files(urls: List[str], download_dir: str) -> List[str]:
    """Download .map files from a list of URLs into a local directory.

    Each URL is downloaded and saved under ``download_dir`` using the
    last segment of the URL path as the filename. If two URLs share the
    same filename, a numeric suffix is appended to avoid collisions.

    Args:
        urls: List of URLs pointing to .map files.
        download_dir: Local directory where downloaded files will be saved.

    Returns:
        A list of local file paths for the successfully downloaded .map files.
    """
    os.makedirs(download_dir, exist_ok=True)
    downloaded: List[str] = []
    seen_names: dict[str, int] = {}

    for url in urls:
        # Derive a local filename from the URL's last path segment.
        url_path = url.split("?")[0]  # strip query string if present
        base_name = url_path.rstrip("/").split("/")[-1] or "download.map"

        # Ensure the filename ends with .map
        if not base_name.endswith(".map"):
            base_name += ".map"

        # Resolve collisions by appending a counter.
        if base_name in seen_names:
            seen_names[base_name] += 1
            name_root, name_ext = os.path.splitext(base_name)
            local_name = f"{name_root}_{seen_names[base_name]}{name_ext}"
        else:
            seen_names[base_name] = 0
            local_name = base_name

        local_path = os.path.join(download_dir, local_name)

        print(f"[*] Downloading {url} -> {local_path}")
        try:
            urllib.request.urlretrieve(url, local_path)
            print(f"[+] Saved: {local_path}")
            downloaded.append(local_path)
        except urllib.error.URLError as e:
            print(f"[-] Failed to download '{url}': {e}")
        except OSError as e:
            print(f"[-] Could not save '{local_path}': {e}")

    return downloaded


def reconstruct_all(map_files: List[str], output_dir: str) -> List[str]:
    """Reconstruct multiple sourcemaps, each into its own subdirectory.

    Args:
        map_files: List of local .map file paths to process.
        output_dir: Base output directory; each .map gets a subdirectory
            named after its filename (without extension).

    Returns:
        A combined list of all file paths written across all sourcemaps.
    """
    all_written: List[str] = []

    for map_path in map_files:
        if not os.path.isfile(map_path):
            print(f"[-] .map file not found: {map_path}")
            continue

        subdir_name = os.path.splitext(os.path.basename(map_path))[0]
        sub_output_dir = os.path.join(output_dir, subdir_name)

        print(f"\n=== Processing {map_path} -> {sub_output_dir}/ ===")
        all_written.extend(reconstruct_from_sourcemap(map_path, sub_output_dir))

    return all_written


# --------------------------------------------------------------------------
# Secret scanning
# --------------------------------------------------------------------------

def highlight_matches(line: str, matches: List[re.Match]) -> str:
    """Wrap each regex match in a line with ANSI red/bold escape codes.

    Args:
        line: The original line of text (without trailing newline).
        matches: Regex matches found in ``line``, in left-to-right order.

    Returns:
        The line with every match visually highlighted in red.
    """
    highlighted = line
    # Replace from right to left so earlier match offsets stay valid.
    for match in reversed(matches):
        highlighted = (
            highlighted[: match.start()]
            + f"{ANSI_RED}{ANSI_BOLD}{match.group()}{ANSI_RESET}"
            + highlighted[match.end():]
        )
    return highlighted


def scan_directory_for_secrets(
    root_dir: str,
    pattern: Pattern[str],
    exclude_dirs: Optional[set] = None,
) -> int:
    """Recursively scan a directory for regex matches and print them.

    Walks ``root_dir``, skipping any directory named in ``exclude_dirs``
    (e.g. ``node_modules``), and prints every matching line with the
    matched text highlighted in red.

    Args:
        root_dir: Directory to scan recursively.
        pattern: Compiled regular expression to search for.
        exclude_dirs: Directory names to skip entirely. Defaults to
            EXCLUDED_DIRS.

    Returns:
        The total number of matches found across all files.
    """
    exclude_dirs = exclude_dirs if exclude_dirs is not None else EXCLUDED_DIRS
    total_matches = 0

    for dirpath, dirnames, filenames in os.walk(root_dir):
        # Prune excluded directories in-place so os.walk skips them entirely.
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs]

        for filename in filenames:
            file_path = os.path.join(dirpath, filename)

            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except OSError:
                continue

            file_header_printed = False

            for line_number, line in enumerate(lines, start=1):
                matches = list(pattern.finditer(line))
                if not matches:
                    continue

                if not file_header_printed:
                    print(f"\n{ANSI_CYAN}{ANSI_BOLD}[FILE] {file_path}{ANSI_RESET}")
                    file_header_printed = True

                highlighted_line = highlight_matches(line.rstrip("\n"), matches)
                print(f"  L{line_number}: {highlighted_line}")
                total_matches += len(matches)

    print(f"\n[OK] Secret scan complete. Total matches: {total_matches}")
    return total_matches


# --------------------------------------------------------------------------
# Comment scanning
# --------------------------------------------------------------------------

def scan_directory_for_comments(
    root_dir: str,
    exclude_dirs: Optional[set] = None,
) -> int:
    """Recursively scan a directory and print every comment found.

    Detects single-line comments (``//``, ``#``), block comments
    (``/* */``, ``/** */``), HTML/XML comments (``<!-- -->``), and
    JSX comments (``{/* */}``).  Multi-line delimiters that open or
    close without their pair on the same line are also reported so that
    no commented line is silently skipped.

    Args:
        root_dir: Directory to scan recursively.
        exclude_dirs: Directory names to skip entirely.  Defaults to
            ``EXCLUDED_DIRS``.

    Returns:
        Total number of comment matches found across all files.
    """
    exclude_dirs = exclude_dirs if exclude_dirs is not None else EXCLUDED_DIRS
    total_comments = 0

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs]

        for filename in filenames:
            file_path = os.path.join(dirpath, filename)

            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except OSError:
                continue

            file_header_printed = False

            for line_number, line in enumerate(lines, start=1):
                stripped = line.rstrip("\n")
                matches = list(COMMENT_REGEX.finditer(stripped))
                if not matches:
                    continue

                if not file_header_printed:
                    print(f"\n{ANSI_CYAN}{ANSI_BOLD}[FILE] {file_path}{ANSI_RESET}")
                    file_header_printed = True

                # Highlight every matched comment span in green.
                highlighted = stripped
                for match in reversed(matches):
                    highlighted = (
                        highlighted[: match.start()]
                        + f"{ANSI_GREEN}{ANSI_BOLD}{match.group()}{ANSI_RESET}"
                        + highlighted[match.end():]
                    )

                # Show which comment type(s) were found on this line.
                kinds = []
                for match in matches:
                    for i, (label, _) in enumerate(COMMENT_PATTERNS):
                        if match.lastgroup == f"t{i}":
                            if label not in kinds:
                                kinds.append(label)

                kind_tag = f"{ANSI_YELLOW}[{', '.join(kinds)}]{ANSI_RESET}" if kinds else ""
                print(f"  L{line_number} {kind_tag}: {highlighted}")
                total_comments += len(matches)

    print(f"\n[OK] Comment scan complete. Total matches: {total_comments}")
    return total_comments


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    """Build and return the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="reconstruct.py",
        description="Reconstruct frontend source code from JavaScript sourcemap (.map) "
                    "files, and optionally scan the result for hardcoded secrets.",
    )

    parser.add_argument(
        "map_file",
        nargs="?",
        help="Path to a single .map file to reconstruct.",
    )
    parser.add_argument(
        "-o", "--output",
        dest="output_dir",
        default=DEFAULT_OUTPUT_DIR,
        help=f"Output directory (default: '{DEFAULT_OUTPUT_DIR}').",
    )
    parser.add_argument(
        "-f", "--file",
        dest="map_list_file",
        help="Text file containing one .map URL per line. Each URL is downloaded "
             f"into '{MAP_FILES_DIR}/' before reconstruction.",
    )
    parser.add_argument(
        "-r", "--regex",
        action="store_true",
        help="Scan files for hardcoded secrets/credentials and highlight matches in red. "
             "Can be used standalone (with -o pointing to an already-reconstructed "
             "directory) without reconstructing anything, or combined with a .map "
             "file / -f to scan immediately after reconstruction.",
    )
    parser.add_argument(
        "--pattern",
        dest="custom_pattern",
        help="Custom regex pattern to use with -r/--regex instead of the built-in "
             "secret-detection pattern.",
    )
    parser.add_argument(
        "--map-dir",
        dest="map_dir",
        default=MAP_FILES_DIR,
        help=f"Directory where downloaded .map files are saved (default: '{MAP_FILES_DIR}').",
    )
    parser.add_argument(
        "-c", "--comments",
        action="store_true",
        help="After the regex scan, print every comment found in the reconstructed "
             "files (// # /* */ <!-- --> {/* */} and JSDoc). "
             "Can also be used standalone with -o <dir> and without -r.",
    )

    return parser


def run_scan_only(output_dir: str, pattern: Pattern[str], scan_comments: bool = False) -> None:
    """Run the secret scanner (and optionally the comment scanner) standalone,
    without any reconstruction step.

    Args:
        output_dir: Directory to scan; must already exist.
        pattern: Compiled regex pattern to search for.
        scan_comments: When True, also run the comment scanner after secrets.
    """
    if not os.path.isdir(output_dir):
        print(f"[-] Directory '{output_dir}' does not exist. "
              f"Provide a valid path with -o/--output.")
        sys.exit(1)

    print(f"{ANSI_BOLD}=== Scanning '{output_dir}/' for hardcoded secrets ==={ANSI_RESET}")
    scan_directory_for_secrets(output_dir, pattern)

    if scan_comments:
        print(f"\n{ANSI_BOLD}=== Scanning '{output_dir}/' for comments ==={ANSI_RESET}")
        scan_directory_for_comments(output_dir)


def run_reconstruction(args: argparse.Namespace) -> None:
    """Run the reconstruction step (single .map or list via -f), then
    optionally scan the result if -r/--regex or -c/--comments were passed.

    When -f is used, URLs are first downloaded into ``args.map_dir`` and
    the resulting local paths are then reconstructed.

    Args:
        args: Parsed command-line arguments.
    """
    if args.map_list_file:
        urls = read_map_list(args.map_list_file)
        if not urls:
            print(f"[-] List file '{args.map_list_file}' contains no valid entries.")
            sys.exit(1)

        print(f"\n=== Downloading {len(urls)} .map file(s) into '{args.map_dir}/' ===")
        local_map_files = download_map_files(urls, args.map_dir)

        if not local_map_files:
            print("[-] No .map files were downloaded successfully. Aborting.")
            sys.exit(1)

        reconstruct_all(local_map_files, args.output_dir)
    else:
        reconstruct_from_sourcemap(args.map_file, args.output_dir)

    print(f"\n[OK] Reconstruction complete in '{args.output_dir}/'")

    if args.regex:
        pattern = re.compile(
            args.custom_pattern if args.custom_pattern else DEFAULT_SECRET_PATTERN,
            re.IGNORECASE,
        )
        print(f"\n{ANSI_BOLD}=== Scanning '{args.output_dir}/' for hardcoded secrets ==={ANSI_RESET}")
        scan_directory_for_secrets(args.output_dir, pattern)

    if args.comments:
        print(f"\n{ANSI_BOLD}=== Scanning '{args.output_dir}/' for comments ==={ANSI_RESET}")
        scan_directory_for_comments(args.output_dir)


def main() -> None:
    """Entry point: parse arguments and dispatch to the right workflow."""
    parser = build_arg_parser()
    args = parser.parse_args()

    no_reconstruction_target = not args.map_file and not args.map_list_file

    if no_reconstruction_target:
        if not args.regex and not args.comments:
            parser.error(
                "You must provide a <map_file>, use -f/--file <urls.txt>, "
                "or use -r/--regex and/or -c/--comments together with "
                "-o <already_reconstructed_dir>."
            )

        pattern = re.compile(
            args.custom_pattern if args.custom_pattern else DEFAULT_SECRET_PATTERN,
            re.IGNORECASE,
        )
        run_scan_only(args.output_dir, pattern, scan_comments=args.comments)
        return

    run_reconstruction(args)


if __name__ == "__main__":
    main()