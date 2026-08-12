from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from http import cookies
from http.cookiejar import CookieJar
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse
from urllib.request import HTTPCookieProcessor, Request, build_opener, urlopen
import argparse
import base64
import html
import json
import mimetypes
import os
import re
import secrets
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
PORTAL = ROOT / "outputs" / "redmine-requests-portal.html"
SESSION_FILE = ROOT / "work" / "portal_sessions.json"
SESSIONS = {}
SESSION_LOCK = threading.RLock()
SESSION_TTL_SECONDS = int(os.environ.get("PORTAL_SESSION_TTL_SECONDS", str(7 * 24 * 60 * 60)))
DEFAULT_REDMINE_URL = os.environ.get("PORTAL_REDMINE_URL", "http://10.210.119.86")
REDMINE_SERVICE_API_KEY = os.environ.get("PORTAL_REDMINE_API_KEY", "")
REDMINE_GROUP = os.environ.get("PORTAL_REDMINE_GROUP", "users")
PROJECT_ACCESS_CACHE_SECONDS = int(os.environ.get("PORTAL_PROJECT_ACCESS_CACHE_SECONDS", "300"))


def load_sessions():
    global SESSIONS
    if not SESSION_FILE.exists():
        SESSIONS = {}
        return
    try:
        text = SESSION_FILE.read_text(encoding="utf-8")
        data, _ = json.JSONDecoder().raw_decode(text)
    except (OSError, json.JSONDecodeError):
        SESSIONS = {}
        return
    now = time.time()
    with SESSION_LOCK:
        SESSIONS = {
            session_id: session
            for session_id, session in data.items()
            if isinstance(session, dict) and session.get("expires_at", 0) > now
        }


def save_sessions():
    SESSION_FILE.parent.mkdir(parents=True, exist_ok=True)
    with SESSION_LOCK:
        payload = json.dumps(SESSIONS, ensure_ascii=False, indent=2)
        tmp_file = SESSION_FILE.with_name(f"{SESSION_FILE.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp_file.write_text(payload, encoding="utf-8")
        tmp_file.replace(SESSION_FILE)


def latest_valid_session():
    now = time.time()
    with SESSION_LOCK:
        candidates = [
            (session.get("expires_at", 0), session_id, session)
            for session_id, session in SESSIONS.items()
            if isinstance(session, dict) and session.get("expires_at", 0) > now
        ]
    if not candidates:
        return None, None
    _, session_id, session = max(candidates, key=lambda item: item[0])
    return session_id, session


def normalize_groups(groups):
    normalized = []
    seen = set()
    for group in groups or []:
        group_id = group.get("id") if isinstance(group, dict) else None
        group_name = group.get("name") if isinstance(group, dict) else str(group or "")
        if not group_id and not group_name:
            continue
        key = (str(group_id or ""), str(group_name or "").lower())
        if key in seen:
            continue
        seen.add(key)
        normalized.append({"id": group_id, "name": group_name})
    return normalized


def group_ids(groups):
    return {str(group.get("id")) for group in groups or [] if group.get("id") is not None}


def group_names(groups):
    return {str(group.get("name", "")).strip().lower() for group in groups or [] if group.get("name")}


def service_headers(fallback_api_key=""):
    api_key = REDMINE_SERVICE_API_KEY or fallback_api_key
    headers = {"Accept": "application/json"}
    if api_key:
        headers["X-Redmine-API-Key"] = api_key
    return headers


def project_ref_matches(project, ref):
    target = str(ref or "").strip()
    if not target:
        return False
    values = {
        str(project.get("id", "")),
        str(project.get("identifier", "")),
        str(project.get("name", "")),
    }
    return target in values


def membership_matches_session(membership, session):
    user_id = str(session.get("userId") or "")
    groups = session.get("groups") or []
    allowed_group_ids = group_ids(groups)
    allowed_group_names = group_names(groups)

    member_user = membership.get("user") or {}
    if user_id and str(member_user.get("id") or "") == user_id:
        return True

    member_group = membership.get("group") or {}
    member_group_id = str(member_group.get("id") or "")
    member_group_name = str(member_group.get("name") or "").strip().lower()
    if member_group_id and member_group_id in allowed_group_ids:
        return True
    if member_group_name and member_group_name in allowed_group_names:
        return True
    return False


def ensure_session_groups(base_url, session):
    if not session or not session.get("userId"):
        return
    if session.get("groups"):
        return
    groups = lookup_redmine_user_groups(base_url, session.get("userId"))
    if groups:
        session["groups"] = groups
        save_sessions()


def fetch_paginated_redmine_list(base_url, path, collection_name, headers, params=None, limit=100):
    items = []
    offset = 0
    while True:
        query = {"limit": str(limit), "offset": str(offset)}
        query.update(params or {})
        result = fetch_redmine_json(f"{base_url}{path}?{urlencode(query)}", headers)
        if not result.get("ok"):
            return result
        data = result.get("data") or {}
        page_items = data.get(collection_name) or []
        items.extend(page_items)
        total_count = int(data.get("total_count") or len(items))
        offset += len(page_items)
        if not page_items or offset >= total_count:
            return {"ok": True, "items": items}


def get_accessible_projects(base_url, session, fallback_api_key=""):
    if not session:
        return {"ok": False, "error": "Session is required"}
    ensure_session_groups(base_url, session)

    cache = session.get("projectAccess") or {}
    if cache.get("baseUrl") == base_url and cache.get("expires_at", 0) > time.time():
        return {
            "ok": True,
            "projects": cache.get("projects") or [],
        }

    headers = service_headers(fallback_api_key)
    projects_result = fetch_paginated_redmine_list(base_url, "/projects.json", "projects", headers, {"status": "1"})
    if not projects_result.get("ok"):
        return {"ok": False, "error": projects_result.get("error", "Could not load Redmine projects")}

    accessible = []
    for project in projects_result.get("items") or []:
        project_id = project.get("id")
        if project_id is None:
            continue
        memberships_result = fetch_paginated_redmine_list(
            base_url,
            f"/projects/{quote(str(project_id), safe='')}/memberships.json",
            "memberships",
            headers,
        )
        if not memberships_result.get("ok"):
            continue
        if any(membership_matches_session(item, session) for item in memberships_result.get("items") or []):
            accessible.append(project)

    session["projectAccess"] = {
        "baseUrl": base_url,
        "expires_at": time.time() + PROJECT_ACCESS_CACHE_SECONDS,
        "projects": accessible,
    }
    save_sessions()
    return {"ok": True, "projects": accessible}


def project_is_accessible(access, project_ref):
    return any(project_ref_matches(project, project_ref) for project in access.get("projects") or [])


def issue_is_accessible(access, issue):
    project = (issue or {}).get("project") or {}
    return project_is_accessible(access, project.get("id")) or project_is_accessible(access, project.get("name"))


class RedmineProxyHandler(BaseHTTPRequestHandler):
    server_version = "RedminePortalProxy/1.0"

    def log_message(self, format, *args):
        print("%s - %s" % (self.address_string(), format % args))

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "X-Redmine-API-Key, X-Portal-Session, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/redmine-requests-portal.html"):
            self.serve_portal()
            return
        if parsed.path == "/api/auth/session":
            self.auth_session()
            return
        if parsed.path.startswith("/") and parsed.path.rsplit(".", 1)[-1].lower() in {"png", "jpg", "jpeg", "webp", "svg", "avif"}:
            self.serve_asset(parsed.path.lstrip("/"))
            return
        if parsed.path == "/api/redmine/issues":
            if not self.require_session():
                return
            self.proxy_issues(parsed.query)
            return
        if parsed.path.startswith("/api/redmine/issue/"):
            if not self.require_session():
                return
            issue_id = parsed.path.rsplit("/", 1)[-1]
            self.proxy_issue(issue_id, parsed.query)
            return
        if parsed.path == "/api/redmine/projects":
            if not self.require_session():
                return
            self.proxy_projects(parsed.query)
            return
        if parsed.path == "/api/redmine/issue_statuses":
            if not self.require_session():
                return
            self.proxy_issue_statuses(parsed.query)
            return
        if parsed.path == "/api/redmine/issue_priorities":
            if not self.require_session():
                return
            self.proxy_issue_priorities(parsed.query)
            return
        if parsed.path == "/api/redmine/custom_fields":
            if not self.require_session():
                return
            self.proxy_custom_fields(parsed.query)
            return
        if parsed.path.startswith("/api/redmine/project/") and parsed.path.endswith("/memberships"):
            if not self.require_session():
                return
            parts = parsed.path.strip("/").split("/")
            project_id = parts[-2] if len(parts) >= 2 else ""
            self.proxy_project_memberships(project_id, parsed.query)
            return
        if parsed.path.startswith("/api/redmine/project/"):
            if not self.require_session():
                return
            project_id = parsed.path.rsplit("/", 1)[-1]
            self.proxy_project(project_id, parsed.query)
            return
        self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/auth/login":
            self.auth_login()
            return
        if parsed.path == "/api/auth/logout":
            self.auth_logout()
            return
        if parsed.path == "/api/redmine/issues/create":
            if not self.require_session():
                return
            self.proxy_create_issue()
            return
        if parsed.path == "/api/redmine/uploads":
            if not self.require_session():
                return
            self.proxy_upload(parsed.query)
            return
        self.send_json(404, {"error": "Not found"})

    def serve_portal(self):
        if not PORTAL.exists():
            self.send_json(404, {"error": "Portal HTML was not found"})
            return
        body = PORTAL.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        return json.loads(body or "{}")

    def get_session(self, allow_local_restore=False):
        header = self.headers.get("Cookie", "")
        jar = cookies.SimpleCookie()
        try:
            jar.load(header)
        except cookies.CookieError:
            jar = cookies.SimpleCookie()
        cookie_session_id = jar.get("portal_session")
        no_restore = jar.get("portal_no_restore")
        candidates = [
            self.headers.get("X-Portal-Session", "").strip(),
            cookie_session_id.value if cookie_session_id else "",
        ]
        seen = set()
        expired_or_missing = []
        for session_id in [item for item in candidates if item]:
            if session_id in seen:
                continue
            seen.add(session_id)
            session = SESSIONS.get(session_id)
            if not session or session["expires_at"] < time.time():
                expired_or_missing.append(session_id)
                continue
            session["expires_at"] = time.time() + SESSION_TTL_SECONDS
            self.current_session_id = session_id
            self.current_session = session
            save_sessions()
            return session
        for session_id in expired_or_missing:
            SESSIONS.pop(session_id, None)
        if expired_or_missing:
            save_sessions()
        if allow_local_restore and not no_restore:
            restored_session_id, restored_session = latest_valid_session()
            if restored_session_id and restored_session:
                restored_session["expires_at"] = time.time() + SESSION_TTL_SECONDS
                self.current_session_id = restored_session_id
                self.current_session = restored_session
                save_sessions()
                return restored_session
        return None

    def require_session(self):
        if self.get_session():
            return True
        self.send_json(401, {"error": "Требуется авторизация Redmine"})
        return False

    def auth_session(self):
        session = self.get_session(allow_local_restore=True)
        if not session:
            self.send_json(401, {"authenticated": False})
            return
        if not session.get("userId"):
            user_id = lookup_redmine_user_id(
                session.get("redmineUrl", DEFAULT_REDMINE_URL),
                session.get("user", ""),
                session.get("displayName", ""),
            )
            if user_id:
                session["userId"] = user_id
                save_sessions()
        ensure_session_groups(session.get("redmineUrl", DEFAULT_REDMINE_URL), session)
        self.send_json(
            200,
            {
                "authenticated": True,
                "sessionId": self.current_session_id,
                "user": session["user"],
                "userId": session.get("userId"),
                "displayName": session.get("displayName", session["user"]),
                "group": REDMINE_GROUP,
                "groups": session.get("groups") or [],
                "redmineUrl": session.get("redmineUrl", DEFAULT_REDMINE_URL),
            },
            cookie=[
                f"portal_session={self.current_session_id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}",
                "portal_no_restore=; Path=/; SameSite=Lax; Max-Age=0",
            ],
        )

    def auth_login(self):
        try:
            payload = self.read_json_body()
        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "Неверный формат запроса"})
            return

        username = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))
        base_url = str(payload.get("redmineUrl") or DEFAULT_REDMINE_URL).strip().rstrip("/")
        if not username or not password:
            self.send_json(400, {"error": "Введите логин и пароль"})
            return
        if not base_url:
            self.send_json(400, {"error": "Не задан URL Redmine"})
            return

        result = authenticate_redmine_user(base_url, username, password)
        if not result.get("ok"):
            self.send_json(401, {"error": result.get("error", "Авторизация Redmine не выполнена")})
            return

        if not result.get("userId"):
            result["userId"] = lookup_redmine_user_id(base_url, result.get("user", username), result.get("displayName", ""))
        groups = normalize_groups(result.get("groups") or [])
        if result.get("userId"):
            groups = normalize_groups(groups + lookup_redmine_user_groups(base_url, result.get("userId")))

        session_id = secrets.token_urlsafe(32)
        SESSIONS[session_id] = {
            "user": result.get("user", username),
            "userId": result.get("userId"),
            "displayName": result.get("displayName", username),
            "groups": groups,
            "redmineUrl": base_url,
            "expires_at": time.time() + SESSION_TTL_SECONDS,
        }
        save_sessions()
        self.send_json(
            200,
            {
                "authenticated": True,
                "sessionId": session_id,
                "user": SESSIONS[session_id]["user"],
                "userId": SESSIONS[session_id].get("userId"),
                "displayName": SESSIONS[session_id]["displayName"],
                "group": REDMINE_GROUP,
                "groups": SESSIONS[session_id].get("groups") or [],
                "redmineUrl": base_url,
            },
            cookie=[
                f"portal_session={session_id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}",
                "portal_no_restore=; Path=/; SameSite=Lax; Max-Age=0",
            ],
        )

    def auth_logout(self):
        header = self.headers.get("Cookie", "")
        jar = cookies.SimpleCookie()
        try:
            jar.load(header)
        except cookies.CookieError:
            pass
        session_id = jar.get("portal_session")
        if session_id:
            SESSIONS.pop(session_id.value, None)
        header_session_id = self.headers.get("X-Portal-Session", "").strip()
        if header_session_id:
            SESSIONS.pop(header_session_id, None)
        if session_id or header_session_id:
            save_sessions()
        self.send_json(
            200,
            {"ok": True},
            cookie=[
                "portal_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
                "portal_no_restore=1; Path=/; SameSite=Lax; Max-Age=3600",
            ],
        )

    def serve_asset(self, asset_name):
        asset_path = (ROOT / "outputs" / asset_name).resolve()
        outputs_dir = (ROOT / "outputs").resolve()
        if outputs_dir not in asset_path.parents or not asset_path.exists() or not asset_path.is_file():
            self.send_json(404, {"error": "Asset was not found"})
            return
        body = asset_path.read_bytes()
        content_type = mimetypes.guess_type(asset_path.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def proxy_issues(self, query):
        params = parse_qs(query)
        base_url = (params.get("base_url") or [""])[0].strip().rstrip("/")
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()

        if not base_url:
            self.send_json(400, {"error": "base_url is required"})
            return

        access = get_accessible_projects(base_url, getattr(self, "current_session", None), api_key)
        if not access.get("ok"):
            self.send_json(502, {"error": access.get("error", "Could not resolve Redmine project access")})
            return

        base_params = {
            "status_id": (params.get("status_id") or ["*"])[0],
            "limit": (params.get("limit") or ["100"])[0],
            "sort": (params.get("sort") or ["updated_on:desc"])[0],
        }
        passthrough_params = [
            "subproject_id",
            "assigned_to_id",
            "author_id",
            "tracker_id",
            "priority_id",
        ]
        for param in passthrough_params:
            if params.get(param):
                base_params[param] = params[param][0]

        requested_project = (params.get("project_id") or [""])[0]
        if requested_project and not project_is_accessible(access, requested_project):
            self.send_json(403, {"error": "Project is not available for your Redmine group"})
            return

        headers = service_headers(api_key)
        projects = access.get("projects") or []
        issue_limit = int(base_params.get("limit") or "100")
        collected = {}

        project_refs = [requested_project] if requested_project else [project.get("id") for project in projects]
        for project_ref in [item for item in project_refs if item]:
            upstream_params = dict(base_params)
            upstream_params["project_id"] = str(project_ref)
            result = fetch_redmine_json(f"{base_url}/issues.json?{urlencode(upstream_params)}", headers)
            if not result.get("ok"):
                self.send_json(502, {"error": result.get("error", "Could not load Redmine issues")})
                return
            for issue in result.get("data", {}).get("issues") or []:
                if issue_is_accessible(access, issue):
                    collected[issue.get("id")] = issue

        issues = list(collected.values())
        issues.sort(key=lambda item: item.get("updated_on") or "", reverse=True)
        issues = issues[:issue_limit]
        self.send_json(
            200,
            {
                "issues": issues,
                "total_count": len(issues),
                "offset": 0,
                "limit": issue_limit,
            },
        )

    def proxy_projects(self, query):
        params = parse_qs(query)
        base_url = (params.get("base_url") or [""])[0].strip().rstrip("/")
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()

        if not base_url:
            self.send_json(400, {"error": "base_url is required"})
            return

        access = get_accessible_projects(base_url, getattr(self, "current_session", None), api_key)
        if not access.get("ok"):
            self.send_json(502, {"error": access.get("error", "Could not resolve Redmine project access")})
            return

        projects = access.get("projects") or []
        self.send_json(
            200,
            {
                "projects": projects,
                "total_count": len(projects),
                "offset": 0,
                "limit": len(projects),
            },
        )

    def proxy_simple_get(self, query, upstream_path, upstream_params=None):
        params = parse_qs(query)
        base_url = (params.get("base_url") or [""])[0].strip().rstrip("/")
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()

        if not base_url or not api_key:
            self.send_json(400, {"error": "base_url and X-Redmine-API-Key are required"})
            return

        upstream_query = urlencode(upstream_params or {})
        upstream_url = f"{base_url}{upstream_path}"
        if upstream_query:
            upstream_url = f"{upstream_url}?{upstream_query}"
        request = Request(
            upstream_url,
            headers={
                "Accept": "application/json",
                "X-Redmine-API-Key": api_key,
            },
        )

        try:
            with urlopen(request, timeout=20) as response:
                body = response.read()
                self.send_response(response.status)
                self.send_header("Content-Type", response.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            self.send_json(error.code, {"error": body or error.reason})
        except URLError as error:
            self.send_json(502, {"error": str(error.reason)})
        except TimeoutError:
            self.send_json(504, {"error": "Redmine request timed out"})

    def proxy_issue_statuses(self, query):
        self.proxy_simple_get(query, "/issue_statuses.json")

    def proxy_issue_priorities(self, query):
        self.proxy_simple_get(query, "/enumerations/issue_priorities.json")

    def proxy_custom_fields(self, query):
        self.proxy_simple_get(query, "/custom_fields.json")

    def proxy_project_memberships(self, project_id, query):
        if not project_id:
            self.send_json(400, {"error": "project_id is required"})
            return
        params = parse_qs(query)
        base_url = (params.get("base_url") or [""])[0].strip().rstrip("/")
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()
        if not base_url:
            self.send_json(400, {"error": "base_url is required"})
            return
        access = get_accessible_projects(base_url, getattr(self, "current_session", None), api_key)
        if not access.get("ok"):
            self.send_json(502, {"error": access.get("error", "Could not resolve Redmine project access")})
            return
        if not project_is_accessible(access, project_id):
            self.send_json(403, {"error": "Project is not available for your Redmine group"})
            return
        result = fetch_redmine_json(
            f"{base_url}/projects/{quote(str(project_id), safe='')}/memberships.json?{urlencode({'limit': '100'})}",
            service_headers(api_key),
        )
        if not result.get("ok"):
            self.send_json(502, {"error": result.get("error", "Could not load project memberships")})
            return
        self.send_json(200, result.get("data") or {})

    def proxy_project(self, project_id, query):
        params = parse_qs(query)
        base_url = (params.get("base_url") or [""])[0].strip().rstrip("/")
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()

        if not project_id or not base_url:
            self.send_json(400, {"error": "project_id and base_url are required"})
            return

        access = get_accessible_projects(base_url, getattr(self, "current_session", None), api_key)
        if not access.get("ok"):
            self.send_json(502, {"error": access.get("error", "Could not resolve Redmine project access")})
            return
        if not project_is_accessible(access, project_id):
            self.send_json(403, {"error": "Project is not available for your Redmine group"})
            return

        upstream_params = {"include": (params.get("include") or ["trackers,issue_categories,enabled_modules,issue_custom_fields"])[0]}
        upstream_url = f"{base_url}/projects/{quote(str(project_id), safe='')}.json?{urlencode(upstream_params)}"
        result = fetch_redmine_json(upstream_url, service_headers(api_key))
        if not result.get("ok"):
            self.send_json(502, {"error": result.get("error", "Could not load Redmine project")})
            return
        self.send_json(200, result.get("data") or {})

    def proxy_create_issue(self):
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()
        try:
            payload = self.read_json_body()
        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "Invalid JSON body"})
            return

        base_url = str(payload.get("base_url") or "").strip().rstrip("/")
        issue = payload.get("issue") or {}
        if not base_url or not issue.get("project_id") or not issue.get("subject"):
            self.send_json(400, {"error": "base_url, project_id and subject are required"})
            return

        access = get_accessible_projects(base_url, getattr(self, "current_session", None), api_key)
        if not access.get("ok"):
            self.send_json(502, {"error": access.get("error", "Could not resolve Redmine project access")})
            return
        if not project_is_accessible(access, issue.get("project_id")):
            self.send_json(403, {"error": "Project is not available for your Redmine group"})
            return

        body = json.dumps({"issue": issue}, ensure_ascii=False).encode("utf-8")
        request = Request(
            f"{base_url}/issues.json",
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-Redmine-API-Key": REDMINE_SERVICE_API_KEY or api_key,
            },
            method="POST",
        )

        try:
            with urlopen(request, timeout=20) as response:
                response_body = response.read()
                self.send_response(response.status)
                self.send_header("Content-Type", response.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(response_body)))
                self.end_headers()
                self.wfile.write(response_body)
        except HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                payload = {"error": body or error.reason}
            self.send_json(error.code, payload)
        except URLError as error:
            self.send_json(502, {"error": str(error.reason)})
        except TimeoutError:
            self.send_json(504, {"error": "Redmine request timed out"})

    def proxy_upload(self, query):
        params = parse_qs(query)
        base_url = (params.get("base_url") or [""])[0].strip().rstrip("/")
        filename = (params.get("filename") or ["attachment"])[0].strip() or "attachment"
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        if not base_url or length <= 0:
            self.send_json(400, {"error": "base_url and file body are required"})
            return

        body = self.rfile.read(length)
        request = Request(
            f"{base_url}/uploads.json?{urlencode({'filename': filename})}",
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/octet-stream",
                "X-Redmine-API-Key": REDMINE_SERVICE_API_KEY or api_key,
            },
            method="POST",
        )

        try:
            with urlopen(request, timeout=30) as response:
                response_body = response.read()
                self.send_response(response.status)
                self.send_header("Content-Type", response.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(response_body)))
                self.end_headers()
                self.wfile.write(response_body)
        except HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                payload = {"error": body or error.reason}
            self.send_json(error.code, payload)
        except URLError as error:
            self.send_json(502, {"error": str(error.reason)})
        except TimeoutError:
            self.send_json(504, {"error": "Redmine upload timed out"})

    def proxy_issue(self, issue_id, query):
        params = parse_qs(query)
        base_url = (params.get("base_url") or [""])[0].strip().rstrip("/")
        api_key = self.headers.get("X-Redmine-API-Key", "").strip()

        if not issue_id.isdigit() or not base_url:
            self.send_json(400, {"error": "issue_id and base_url are required"})
            return

        upstream_params = {
            "include": (params.get("include") or ["journals,attachments,relations,children"])[0],
        }
        upstream_url = f"{base_url}/issues/{issue_id}.json?{urlencode(upstream_params)}"
        result = fetch_redmine_json(upstream_url, service_headers(api_key))
        if not result.get("ok"):
            self.send_json(502, {"error": result.get("error", "Could not load Redmine issue")})
            return
        issue = (result.get("data") or {}).get("issue") or {}
        access = get_accessible_projects(base_url, getattr(self, "current_session", None), api_key)
        if not access.get("ok"):
            self.send_json(502, {"error": access.get("error", "Could not resolve Redmine project access")})
            return
        if not issue_is_accessible(access, issue):
            self.send_json(403, {"error": "Issue project is not available for your Redmine group"})
            return
        self.send_json(200, result.get("data") or {})

    def send_json(self, status, payload, cookie=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if cookie:
            cookies_to_send = cookie if isinstance(cookie, (list, tuple)) else [cookie]
            for cookie_value in cookies_to_send:
                self.send_header("Set-Cookie", cookie_value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def authenticate_redmine_user(base_url, username, password):
    credentials = f"{username}:{password}".encode("utf-8")
    basic_token = base64.b64encode(credentials).decode("ascii")
    auth_headers = {
        "Accept": "application/json",
        "Authorization": f"Basic {basic_token}",
    }

    current = fetch_redmine_json(f"{base_url}/users/current.json?include=groups", auth_headers)
    if not current.get("ok"):
        return authenticate_redmine_web_login(base_url, username, password)

    user = current.get("data", {}).get("user") or {}
    login = user.get("login") or username

    display_name = " ".join(
        part for part in [str(user.get("firstname", "")).strip(), str(user.get("lastname", "")).strip()] if part
    )
    return {
        "ok": True,
        "user": login,
        "userId": user.get("id"),
        "displayName": display_name or user.get("mail") or login,
        "groups": normalize_groups(user.get("groups") or []),
    }


def lookup_redmine_user_groups(base_url, user_id):
    if not REDMINE_SERVICE_API_KEY or not user_id:
        return []
    headers = service_headers()
    result = fetch_redmine_json(f"{base_url}/users/{quote(str(user_id), safe='')}.json?include=groups", headers)
    if not result.get("ok"):
        return []
    user = result.get("data", {}).get("user") or {}
    return normalize_groups(user.get("groups") or [])


def lookup_redmine_user_id(base_url, login, display_name=""):
    if not REDMINE_SERVICE_API_KEY:
        return None
    headers = {
        "Accept": "application/json",
        "X-Redmine-API-Key": REDMINE_SERVICE_API_KEY,
    }
    candidates = [str(login or "").strip(), str(display_name or "").strip()]
    for candidate in [item for item in candidates if item]:
        params = urlencode({"name": candidate, "limit": "20"})
        result = fetch_redmine_json(f"{base_url}/users.json?{params}", headers)
        if not result.get("ok"):
            continue
        users = result.get("data", {}).get("users") or []
        candidate_lower = candidate.lower()
        for user in users:
            full_name = " ".join(
                part for part in [str(user.get("firstname", "")).strip(), str(user.get("lastname", "")).strip()] if part
            ).lower()
            if str(user.get("login", "")).lower() == candidate_lower or full_name == candidate_lower:
                return user.get("id")
        if users:
            return users[0].get("id")
    return None


def authenticate_redmine_web_login(base_url, username, password):
    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))
    login_url = f"{base_url}/login"

    try:
        with opener.open(Request(login_url, headers={"Accept": "text/html"}), timeout=20) as response:
            login_page = response.read().decode("utf-8", errors="replace")
    except HTTPError as error:
        return {"ok": False, "error": f"Redmine login page error: HTTP {error.code}"}
    except URLError as error:
        return {"ok": False, "error": f"Redmine недоступен: {error.reason}"}
    except TimeoutError:
        return {"ok": False, "error": "Redmine не ответил за 20 секунд"}

    token_match = re.search(r'name=["\']authenticity_token["\']\s+value=["\']([^"\']+)["\']', login_page)
    if not token_match:
        token_match = re.search(r'value=["\']([^"\']+)["\']\s+name=["\']authenticity_token["\']', login_page)

    form = {
        "username": username,
        "password": password,
        "login": "Войти",
    }
    if token_match:
        form["authenticity_token"] = html.unescape(token_match.group(1))

    body = urlencode(form).encode("utf-8")
    request = Request(
        login_url,
        data=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": login_url,
        },
    )

    try:
        with opener.open(request, timeout=20) as response:
            result_url = response.geturl()
            result_page = response.read().decode("utf-8", errors="replace")
    except HTTPError as error:
        if error.code in (401, 403):
            return {"ok": False, "error": "Redmine не принял логин или пароль"}
        return {"ok": False, "error": f"Redmine login error: HTTP {error.code}"}
    except URLError as error:
        return {"ok": False, "error": f"Redmine недоступен: {error.reason}"}
    except TimeoutError:
        return {"ok": False, "error": "Redmine не ответил за 20 секунд"}

    parsed_result = urlparse(result_url)
    login_failed = parsed_result.path.endswith("/login") and (
        "Invalid user or password" in result_page
        or "Неверное имя пользователя или пароль" in result_page
        or 'name="password"' in result_page
    )
    if login_failed:
        return {"ok": False, "error": "Redmine не принял логин или пароль"}

    account_url = urljoin(base_url + "/", "my/account")
    try:
        with opener.open(Request(account_url, headers={"Accept": "text/html"}), timeout=20) as response:
            account_page = response.read().decode("utf-8", errors="replace")
            account_path = urlparse(response.geturl()).path
    except Exception:
        account_page = result_page
        account_path = parsed_result.path

    if account_path.endswith("/login") or 'name="password"' in account_page:
        return {"ok": False, "error": "Redmine не принял логин или пароль"}

    return {
        "ok": True,
        "user": username,
        "displayName": username,
    }


def fetch_redmine_json(url, headers):
    request = Request(url, headers=headers)
    try:
        with urlopen(request, timeout=20) as response:
            body = response.read().decode("utf-8", errors="replace")
            return {"ok": True, "data": json.loads(body or "{}")}
    except HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        if error.code in (401, 403):
            return {"ok": False, "error": "Redmine не принял логин или пароль"}
        return {"ok": False, "error": body or error.reason}
    except URLError as error:
        return {"ok": False, "error": f"Redmine недоступен: {error.reason}"}
    except TimeoutError:
        return {"ok": False, "error": "Redmine не ответил за 20 секунд"}
    except json.JSONDecodeError:
        return {"ok": False, "error": "Redmine вернул не JSON-ответ"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()

    load_sessions()
    server = ThreadingHTTPServer((args.host, args.port), RedmineProxyHandler)
    print(f"Redmine portal proxy: http://{args.host}:{args.port}/")
    server.serve_forever()


if __name__ == "__main__":
    main()
