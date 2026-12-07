#!/usr/bin/env python3
"""VulnGuard 端到端验收脚本。

只依赖 Python 标准库，通过新前端入口（默认 http://127.0.0.1:8080）访问后端，
因此走的是与浏览器完全一致的同源会话、CSRF 与上传下载链路。

用法:
    python deploy/acceptance.py                 # 跑完整流程
    python deploy/acceptance.py --ws vg_e2e     # 复用已有工作区
    python deploy/acceptance.py --base http://127.0.0.1:8080 --user faraday --password vulnguard-admin

退出码 0 表示全部检查通过，1 表示存在失败项。
"""

import argparse
import csv
import io
import json
import mimetypes
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.cookiejar import CookieJar

DEFAULT_BASE = os.environ.get("VG_BASE", "http://127.0.0.1:8080")
DEFAULT_REPORT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "faraday-demo-report.xml")

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
RESET = "\033[0m"


class Session:
    """带 Cookie 的极简 API 客户端。"""

    def __init__(self, base):
        self.base = base.rstrip("/")
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPRedirectHandler(),
        )
        self.csrf_token = ""

    def _url(self, path, query=None):
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        return url

    def request(self, method, path, query=None, body=None, form=None, files=None, headers=None):
        url = self._url(path, query)
        hdrs = {"Accept": "application/json"}
        if headers:
            hdrs.update(headers)

        data = None
        if files is not None or form is not None:
            data, content_type = _encode_multipart(form or {}, files or {})
            hdrs["Content-Type"] = content_type
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=120) as resp:
                return Response(resp.status, resp.headers, resp.read())
        except urllib.error.HTTPError as exc:
            return Response(exc.code, exc.headers, exc.read())

    def get(self, path, query=None, **kw):
        return self.request("GET", path, query=query, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body=body, **kw)

    def put(self, path, body=None, **kw):
        return self.request("PUT", path, body=body, **kw)

    def patch(self, path, body=None, **kw):
        return self.request("PATCH", path, body=body, **kw)

    def delete(self, path, body=None, **kw):
        return self.request("DELETE", path, body=body, **kw)


class Response:
    def __init__(self, status, headers, raw):
        self.status = status
        self.headers = headers
        self.raw = raw

    @property
    def text(self):
        return self.raw.decode("utf-8", "replace")

    @property
    def json(self):
        try:
            return json.loads(self.text)
        except Exception:
            return None

    @property
    def ok(self):
        return 200 <= self.status < 300


def _encode_multipart(form, files):
    boundary = "----vulnguard" + uuid.uuid4().hex
    buf = io.BytesIO()
    for key, value in form.items():
        buf.write(f"--{boundary}\r\n".encode())
        buf.write(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode())
        buf.write(str(value).encode("utf-8"))
        buf.write(b"\r\n")
    for key, (filename, content) in files.items():
        ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        buf.write(f"--{boundary}\r\n".encode())
        buf.write(
            f'Content-Disposition: form-data; name="{key}"; filename="{filename}"\r\n'.encode()
        )
        buf.write(f"Content-Type: {ctype}\r\n\r\n".encode())
        buf.write(content)
        buf.write(b"\r\n")
    buf.write(f"--{boundary}--\r\n".encode())
    return buf.getvalue(), f"multipart/form-data; boundary={boundary}"


class Checks:
    """收集检查结果，最后统一输出矩阵。"""

    def __init__(self):
        self.rows = []

    def add(self, area, name, status, detail=""):
        self.rows.append((area, name, status, detail))
        color = {"PASS": GREEN, "FAIL": RED, "WARN": YELLOW}.get(status, "")
        print(f"  {color}[{status}]{RESET} {name}" + (f" — {detail}" if detail else ""))

    def passed(self):
        return all(r[2] != "FAIL" for r in self.rows)


def _rows(payload, key="rows"):
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    if key in payload and isinstance(payload[key], list):
        return payload[key]
    if "rows" in payload and isinstance(payload["rows"], list):
        return payload["rows"]
    for candidate in ("vulnerabilities", "services", "activities", "commands"):
        if candidate in payload and isinstance(payload[candidate], list):
            return payload[candidate]
    return []


def _values(payload):
    return [item.get("value", item) if isinstance(item, dict) else item for item in _rows(payload)]


def main():
    parser = argparse.ArgumentParser(description="VulnGuard 端到端验收")
    parser.add_argument("--base", default=DEFAULT_BASE, help="新前端入口地址")
    parser.add_argument("--user", default=os.environ.get("VG_USER", "faraday"))
    parser.add_argument("--password", default=os.environ.get("VG_PASSWORD", "vulnguard-admin"))
    parser.add_argument("--ws", default=None, help="复用已有工作区名")
    parser.add_argument("--report", default=DEFAULT_REPORT, help="待导入的示例报告")
    args = parser.parse_args()

    base = args.base.rstrip("/")
    ws_name = args.ws or ("vg_accept_" + uuid.uuid4().hex[:6])
    checks = Checks()
    api = Session(base)

    print(f"\nVulnGuard 验收 — 入口 {base}\n")

    # ---------- 1. 部署与入口 ----------
    print("【一】部署与入口")
    resp = api.get("/", headers={"Accept": "text/html"})
    checks.add("部署", "新前端入口返回 SPA 页面", "PASS" if resp.ok and "<div id=\"root\"" in resp.text
               else "FAIL", f"HTTP {resp.status}")

    resp = api.get("/_api/config")
    checks.add("部署", "同源代理 /_api 指向后端", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    resp = api.get("/_api/v3/ws")
    checks.add("部署", "未登录访问受保护接口返回 401", "PASS" if resp.status == 401 else "FAIL",
               f"HTTP {resp.status}")

    # ---------- 2. 认证 ----------
    print("\n【二】认证与会话")
    resp = api.post("/_api/login", body={"email": args.user, "password": "wrong-password"})
    checks.add("认证", "错误密码被拒绝", "PASS" if not resp.ok else "FAIL", f"HTTP {resp.status}")

    resp = api.post("/_api/login", body={"email": args.user, "password": args.password})
    checks.add("认证", "JSON 登录成功", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    resp = api.get("/_api/session")
    session = resp.json or {}
    api.csrf_token = session.get("csrf_token", "")
    checks.add("认证", "会话 Cookie 与 CSRF 令牌可取", "PASS" if resp.ok and api.csrf_token else "FAIL",
               f"HTTP {resp.status}")

    # ---------- 3. 工作区 ----------
    print("\n【三】工作区")
    resp = api.post("/_api/v3/ws", body={"name": "工作区中文名", "description": "应被拒绝"})
    checks.add("工作区", "中文工作区名被后端拒绝", "PASS" if resp.status in (400, 409) else "FAIL",
               f"HTTP {resp.status}")

    if not args.ws:
        resp = api.post("/_api/v3/ws", body={"name": ws_name, "description": "VulnGuard 验收工作区"})
        if resp.ok:
            ws_name = (resp.json or {}).get("name", ws_name)
            checks.add("工作区", "创建测试工作区", "PASS", ws_name)
        else:
            checks.add("工作区", "创建测试工作区", "FAIL", f"HTTP {resp.status} {resp.text[:120]}")

    resp = api.get("/_api/v3/ws")
    names = [w.get("name") for w in _values(resp.json)]
    checks.add("工作区", "工作区列表可读取", "PASS" if resp.ok and ws_name in names else "FAIL",
               f"共 {len(names)} 个工作区")

    resp = api.get(f"/_api/v3/ws/{ws_name}")
    checks.add("工作区", "按名称读取工作区", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    # ---------- 4. 导入示例 XML ----------
    print("\n【四】导入示例报告")
    if os.path.exists(args.report):
        with open(args.report, "rb") as handle:
            content = handle.read()

        resp = api.post(f"/_api/v3/ws/{ws_name}/upload_report",
                        files={"file": ("faraday-demo-report.xml", content)},
                        form={"csrf_token": api.csrf_token})
        payload = resp.json or {}
        command_id = payload.get("command_id")
        checks.add("导入", "上传示例 XML 返回 command_id", "PASS" if resp.ok and command_id else "FAIL",
                   f"HTTP {resp.status} command_id={command_id}")

        resp = api.post(f"/_api/v3/ws/{ws_name}/upload_report",
                        files={"file": ("faraday-demo-report.xml", content)},
                        form={})
        checks.add("导入", "缺少 CSRF 令牌的上传被拒绝", "PASS" if resp.status == 403 else "FAIL",
                   f"HTTP {resp.status}")

        command = None
        if command_id:
            for _ in range(30):
                time.sleep(1)
                resp = api.get(f"/_api/v3/ws/{ws_name}/commands")
                for item in _rows(resp.json, "commands"):
                    if item.get("id") == command_id:
                        command = item.get("value", item)
                        break
                if command and command.get("duration") not in (None, "In progress"):
                    break
            duration = (command or {}).get("duration")
            checks.add("导入", "后台解析任务结束", "PASS" if command and duration not in (None, "In progress")
                       else "FAIL", f"duration={duration}")

        # 非法报告应产生 error 记录
        resp = api.post(f"/_api/v3/ws/{ws_name}/upload_report",
                        files={"file": ("broken.xml", b"<not-a-valid-report/>")},
                        form={"csrf_token": api.csrf_token})
        broken_id = (resp.json or {}).get("command_id")
        if broken_id:
            for _ in range(20):
                time.sleep(1)
                resp = api.get(f"/_api/v3/ws/{ws_name}/commands")
                broken_outer = next(
                    (i for i in _rows(resp.json, "commands") if i.get("id") == broken_id), None)
                broken = broken_outer.get("value", broken_outer) if broken_outer else None
                if broken and broken.get("duration") not in (None, "In progress"):
                    break
            checks.add("导入", "非法报告被记录为失败任务",
                       "PASS" if broken and broken.get("command") == "error" else "FAIL",
                       f"command={broken.get('command') if broken else 'n/a'}")

        # ---------- 5. 数据核对 ----------
        print("\n【五】资产 / 服务 / 漏洞核对")
        hosts = _values(api.get(f"/_api/v3/ws/{ws_name}/hosts").json)
        services = _values(api.get(f"/_api/v3/ws/{ws_name}/services").json)
        vulns = _values(api.get(f"/_api/v3/ws/{ws_name}/vulns").json)
        checks.add("数据", "资产已入库", "PASS" if hosts else "FAIL", f"{len(hosts)} 台主机")
        checks.add("数据", "服务已入库", "PASS" if services else "FAIL", f"{len(services)} 个服务")
        checks.add("数据", "漏洞已入库", "PASS" if vulns else "FAIL", f"{len(vulns)} 条漏洞")
    else:
        checks.add("导入", "示例报告文件存在", "FAIL", args.report)

    # ---------- 6. 筛选 / 分页 / 排序 ----------
    print("\n【六】漏洞列表能力")
    # /filter 使用 Flask-Restless 格式：op/val（不是 operator/value）
    resp = api.get(f"/_api/v3/ws/{ws_name}/vulns/filter",
                   query={"q": json.dumps({"filters": [{"name": "severity", "op": "eq",
                                                        "val": "medium"}]})})
    filtered = _values(resp.json)
    checks.add("漏洞列表", "按严重等级筛选（后端取值 medium）", "PASS" if resp.ok and filtered else "FAIL",
               f"命中 {len(filtered)} 条")

    resp = api.get(f"/_api/v3/ws/{ws_name}/vulns/filter",
                   query={"q": json.dumps({"filters": [{"name": "severity", "op": "eq",
                                                        "val": "med"}]})})
    checks.add("漏洞列表", "使用显示值 med 筛选被拒绝", "PASS" if resp.status == 400 else "WARN",
               f"HTTP {resp.status}")

    resp = api.get(f"/_api/v3/ws/{ws_name}/vulns", query={"page": 1, "page_size": 1, "sort": "severity"})
    checks.add("漏洞列表", "分页与排序参数可用", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    # 搜索使用直接查询参数而非 JSON
    resp = api.get(f"/_api/v3/ws/{ws_name}/vulns/filter", query={"search": "Demo"})
    checks.add("漏洞列表", "搜索条件可用", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    # ---------- 7. 更新漏洞 ----------
    print("\n【七】漏洞更新与标签")
    target = None
    for item in vulns:
        if item.get("severity") == "med":
            target = item
            break
    target = target or (vulns[0] if vulns else None)

    if target:
        marker = "[VulnGuard acceptance updated]"
        payload = {"status": "closed", "resolution": (target.get("resolution") or "") + marker}
        resp = api.patch(f"/_api/v3/ws/{ws_name}/vulns/{target['id']}", body=payload)
        updated = resp.json or {}
        checks.add("漏洞更新", "更新漏洞状态与修复建议", "PASS" if resp.ok else "FAIL",
                   f"id={target['id']} status={updated.get('status')}")

        resp = api.patch(f"/_api/v3/ws/{ws_name}/vulns/{target['id']}", body={"tags": ["acceptance"]})
        checks.add("漏洞更新", "写入 tags（后端为只读字段）", "WARN" if resp.ok else "PASS",
                   f"HTTP {resp.status}")
    else:
        checks.add("漏洞更新", "找到可更新的漏洞", "FAIL")

    # ---------- 8. 导出 ----------
    print("\n【八】漏洞数据导出")
    # /filter 仅接受直接查询参数筛选，export_csv/export_csv_limited 不能与 q= 同时使用
    resp_csv = api.get(f"/_api/v3/ws/{ws_name}/vulns/filter",
                       query={"severity": "medium", "export_csv": "true"})
    checks.add("导出", "完整 CSV 导出", "PASS" if resp_csv.ok and resp_csv.raw else "FAIL",
               f"HTTP {resp_csv.status} {len(resp_csv.raw)} 字节")

    resp_limited = api.get(f"/_api/v3/ws/{ws_name}/vulns/filter",
                           query={"severity": "medium", "export_csv_limited": "true"})
    checks.add("导出", "限定列 CSV 导出", "PASS" if resp_limited.ok and resp_limited.raw else "FAIL",
               f"HTTP {resp_limited.status} {len(resp_limited.raw)} 字节")

    if resp_csv.ok and resp_csv.raw:
        text = resp_csv.raw.decode("utf-8-sig", "replace")
        rows = list(csv.DictReader(io.StringIO(text)))
        has_marker = any(marker in (row.get("resolution") or "") for row in rows)
        checks.add("导出", "导出内容含筛选结果与已更新字段", "PASS" if rows and has_marker else "FAIL",
                   f"{len(rows)} 行，列：{','.join(rows[0].keys()) if rows else '-'}")

    # ---------- 9. 其他模块 ----------
    print("\n【九】其他模块只读可达性")
    for path, label, key in [
        (f"/_api/v3/ws/{ws_name}/credential", "凭据列表", "rows"),
        (f"/_api/v3/ws/{ws_name}/activities", "导入历史/活动", "activities"),
        (f"/_api/v3/ws/{ws_name}/commands", "处理队列", "rows"),
        ("/_api/v3/vulnerability_template", "漏洞模板", "rows"),
        (f"/_api/v3/ws/{ws_name}/comment", "评论", "rows"),
        ("/_api/v3/agents", "Runner 列表", "rows"),
        ("/_api/v3/agents/active_agents", "在线 Runner", "rows"),
        ("/_api/v3/agent_executions", "Runner 执行记录", "rows"),
        ("/_api/v3/searchfilter", "保存的筛选条件", "rows"),
    ]:
        resp = api.get(path)
        checks.add("模块", f"{label}接口可访问", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    # 模板 CRUD
    resp = api.post("/_api/v3/vulnerability_template",
                    body={"name": "验收模板", "exploitation": "high", "description": "VulnGuard 验收",
                          "resolution": "升级依赖"})
    template_id = (resp.json or {}).get("id")
    checks.add("模块", "创建漏洞模板（name/exploitation/resolution）", "PASS" if resp.ok else "FAIL",
               f"HTTP {resp.status}")
    if template_id:
        resp = api.put(f"/_api/v3/vulnerability_template/{template_id}", body={"name": "验收模板", "exploitation": "high"})
        checks.add("模块", "更新漏洞模板", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")
        resp = api.delete(f"/_api/v3/vulnerability_template/{template_id}")
        checks.add("模块", "删除漏洞模板", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    # 评论
    if target:
        resp = api.post(f"/_api/v3/ws/{ws_name}/comment",
                        body={"text": "VulnGuard 验收评论", "object_type": "vulnerability",
                              "object_id": target["id"]})
        checks.add("模块", "新增漏洞评论", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")

    # ---------- 10. 权限与限制 ----------
    print("\n【十】权限与版本限制")
    resp = api.put(f"/_api/v3/ws/{ws_name}/change_readonly/", body={"readonly": True})
    checks.add("权限", "切换只读状态", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")
    resp = api.put(f"/_api/v3/ws/{ws_name}/vulns/{target['id']}" if target else
                   f"/_api/v3/ws/{ws_name}/vulns/0", body={"status": "open"})
    checks.add("权限", "只读工作区拒绝写入", "PASS" if resp.status == 403 else "FAIL", f"HTTP {resp.status}")
    api.put(f"/_api/v3/ws/{ws_name}/change_readonly/", body={"readonly": False})

    resp = api.put(f"/_api/v3/ws/{ws_name}/deactivate/")
    checks.add("权限", "停用工作区", "PASS" if resp.ok else "FAIL", f"HTTP {resp.status}")
    resp = api.get(f"/_api/v3/ws/{ws_name}/vulns")
    checks.add("权限", "停用工作区拒绝访问", "PASS" if resp.status in (403, 404) else "FAIL",
               f"HTTP {resp.status}")
    api.put(f"/_api/v3/ws/{ws_name}/activate/")

    for path, label in [
        ("/_api/v3/analytics", "分析看板（社区版）"),
        ("/_api/v3/users", "用户管理（社区版）"),
        ("/_api/v3/ws/%s/planner" % ws_name, "Planner（社区版）"),
    ]:
        resp = api.get(path)
        checks.add("限制", f"{label}返回升级提示或 403", "PASS" if resp.status in (403, 404) else "WARN",
                   f"HTTP {resp.status}")

    # ---------- 11. 会话失效 ----------
    print("\n【十一】会话与退出")
    api.post("/_api/logout")
    resp = api.get("/_api/v3/ws")
    checks.add("会话", "退出后受保护接口返回 401", "PASS" if resp.status == 401 else "FAIL",
               f"HTTP {resp.status}")

    # ---------- 输出 ----------
    print("\n" + "=" * 62)
    passed = sum(1 for r in checks.rows if r[2] == "PASS")
    failed = sum(1 for r in checks.rows if r[2] == "FAIL")
    warned = sum(1 for r in checks.rows if r[2] == "WARN")
    print(f"合计：{len(checks.rows)} 项，通过 {passed}，失败 {failed}，受限/告警 {warned}")
    print("=" * 62)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
