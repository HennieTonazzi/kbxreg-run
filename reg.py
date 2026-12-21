#!/usr/bin/env python3
# GitHub Actions (Azure 云出口) 内完成 KoinBX 注册全链路：
# 同 IP 同源页面生成 reCAPTCHA v3 token -> 提交 /auth/signup -> mail.tm 收 OTP -> /auth/verify -> /auth/login
import os, sys, json, time, random, string, re, uuid, traceback
import requests

SITEKEY = "6LfznwQuAAAAAKieCPX1AsJLLKZltFOp7fru3UVN"
API = "https://backend-api.koinbx.com"
PLAT = "38948793434"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
os.makedirs(OUT, exist_ok=True)


def log(*a, **kw):
    kw.setdefault("flush", True)
    print(*a, **kw)


def jdump(name, obj):
    try:
        with open(os.path.join(OUT, name), "w") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2, default=str)
    except Exception as e:
        log("dump err", e)


def gen_password():
    alphabet = "AaBbCcDdEeFfGgHhKkMmNnPpQqRrSsTtUuVvWwXxYyZz"
    s = "".join(random.choice(alphabet) for _ in range(12))
    return "Kx9!" + s + "@7mQ"


def _members(j):
    if isinstance(j, dict):
        return j.get("hydra:member") or j.get("data") or []
    if isinstance(j, list):
        return j
    return []


def mailtm_session():
    s = requests.Session()
    s.headers.update({"Content-Type": "application/json", "Accept": "application/json"})
    dom = None
    for attempt in range(3):
        try:
            r = s.get("https://api.mail.tm/domains", timeout=30)
            log("MAILTM_DOMAINS_RAW", r.status_code, r.text[:300])
            doms = [(d.get("domain"), d.get("isActive")) for d in _members(r.json()) if isinstance(d, dict)]
            for d, act in doms:
                if d and act:
                    dom = d
                    break
            if not dom and doms:
                dom = doms[0][0]
        except Exception as e:
            log("MAILTM_DOM_ERR", str(e)[:200])
        if dom:
            break
        time.sleep(3)
    if not dom:
        dom = "euploading.com"
    log("MAILTM_DOM", dom)
    name = "kbx" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))
    addr = f"{name}@{dom}"
    pw = "Abcd@12345"
    r = s.post("https://api.mail.tm/accounts", json={"address": addr, "password": pw}, timeout=30)
    log("MAILTM_CREATE", r.status_code, r.text[:200])
    if r.status_code not in (200, 201):
        return None
    r = s.post("https://api.mail.tm/token", json={"address": addr, "password": pw}, timeout=30)
    tj = r.json()
    tok = tj.get("token") if isinstance(tj, dict) else None
    log("MAILTM_TOKEN", r.status_code, str(tok)[:40])
    return {"address": addr, "password": pw, "token": tok, "id": tj.get("id") if isinstance(tj, dict) else None}


def poll_otp(addr, mtok, timeout_s=180):
    h = {"Authorization": f"Bearer {mtok}", "Accept": "application/json"}
    t0 = time.time()
    seen = set()
    while time.time() - t0 < timeout_s:
        try:
            r = requests.get("https://api.mail.tm/messages?page=1", headers=h, timeout=30)
            msgs = _members(r.json())
            log("MAILTM_MSGS", len(msgs), [m.get("subject") for m in msgs][:5])
            for m in msgs:
                if not isinstance(m, dict):
                    continue
                mid = m.get("id")
                if mid in seen:
                    continue
                seen.add(mid)
                r2 = requests.get(f"https://api.mail.tm/messages/{mid}", headers=h, timeout=30)
                d = r2.json()
                texts = []
                for part in d.get("text") or []:
                    texts.append(part)
                for part in d.get("html") or []:
                    texts.append(re.sub("<[^>]+>", " ", part))
                if d.get("intro"):
                    texts.append(d["intro"])
                blob = "\n".join(texts)
                log("MAIL_BODY", blob[:800].replace("\n", " "))
                codes = re.findall(r"(?<!\d)(\d{6})(?!\d)", blob)
                if codes:
                    return {"code": codes[0], "raw": blob[:2000], "subject": d.get("subject")}
                codes4 = re.findall(r"(?<!\d)(\d{4,8})(?!\d)", blob)
                if codes4:
                    return {"code": codes4[0], "raw": blob[:2000], "subject": d.get("subject")}
        except Exception as e:
            log("MAIL_POLL_ERR", str(e)[:200])
        time.sleep(5)
    return None


def api_post(path, body, token=None):
    h = {"Content-Type": "application/json", "Accept": "application/json", "kbx-platform": PLAT,
         "Origin": "https://authentication.koinbx.com", "Referer": "https://authentication.koinbx.com/"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    try:
        r = requests.post(API + path, json=body, headers=h, timeout=40)
        return {"status": r.status_code, "body": r.text[:1500],
                "hdrs": {k: v for k, v in r.headers.items() if k.lower() in
                         ("access_token", "refresh_token", "set-cookie", "content-type")}}
    except Exception as e:
        return {"status": -1, "body": str(e)[:300]}


def page_signup(page, email, password, phone, res_dir):
    """在真实页面里走 UI 注册，返回 (signup_response_json, status, out_dict)"""
    out = {}
    page.goto("https://authentication.koinbx.com/register", wait_until="domcontentloaded", timeout=90000)
    page.wait_for_timeout(6000)
    log("TITLE", page.title())
    # 人机行为
    for _ in range(8):
        page.mouse.move(random.randint(100, 1200), random.randint(100, 700), steps=10)
        page.wait_for_timeout(random.randint(150, 500))
    # 填 email
    try:
        el = page.locator("input[name=email]").first
        el.click()
        el.press_sequentially(email, delay=60)
    except Exception as e:
        log("EMAIL_FILL_ERR", e)
    page.wait_for_timeout(800)
    # 填 mobile（如页面要求）
    try:
        mob = page.locator("input[placeholder*=Mobile]").first
        if mob.count() > 0:
            mob.click()
            mob.press_sequentially(phone, delay=60)
            out["mobile_filled"] = True
    except Exception as e:
        log("MOBILE_FILL_ERR", e)
    page.wait_for_timeout(600)
    # 填 password
    try:
        el = page.locator("input[name=password]").first
        el.click()
        el.press_sequentially(password, delay=50)
    except Exception as e:
        log("PW_FILL_ERR", e)
    page.wait_for_timeout(1000)
    # 勾选协议
    try:
        cb = page.locator("input[type=checkbox]").first
        cb.click()
        if not cb.is_checked():
            cb.check(force=True)
    except Exception as e:
        log("CB_ERR", e)
    page.wait_for_timeout(1200)
    # 检查按钮状态
    try:
        btn = page.get_by_role("button", name=re.compile("Create Account", re.I)).first
        out["btn_disabled"] = btn.is_disabled()
        log("BTN_DISABLED", out["btn_disabled"])
        out["body_text"] = page.inner_text("body")[:1200]
    except Exception as e:
        log("BTN_ERR", e)
        return None, None, out
    # 点击提交
    resp_holder = {}

    def on_resp(resp):
        try:
            if "/auth/signup" in resp.url:
                resp_holder["status"] = resp.status
                resp_holder["url"] = resp.url
                try:
                    resp_holder["body"] = resp.text()[:2000]
                except Exception:
                    pass
                try:
                    resp_holder["headers"] = dict(resp.headers)
                except Exception:
                    pass
        except Exception:
            pass

    page.on("response", on_resp)
    btn.click()
    # 等 signup 响应
    t0 = time.time()
    while time.time() - t0 < 45 and "status" not in resp_holder:
        page.wait_for_timeout(800)
    page.wait_for_timeout(1500)
    try:
        page.screenshot(path=os.path.join(res_dir, "after_signup.png"))
    except Exception:
        pass
    out["signup"] = resp_holder
    log("SIGNUP_RESP", json.dumps(resp_holder, ensure_ascii=False)[:1200])
    out["post_body"] = page.inner_text("body")[:800]
    data = None
    if resp_holder.get("body"):
        try:
            data = json.loads(resp_holder["body"])
        except Exception:
            data = None
    return data, resp_holder.get("status"), out


def main():
    result = {"ts": time.time()}
    log("START", time.strftime("%F %T"), "EGRESS_IP:", end=" ")
    try:
        log(requests.get("https://api.ipify.org?format=json", timeout=20).text)
    except Exception as e:
        log("IPERR", e)
    # 1) mail.tm 邮箱
    box = mailtm_session()
    log("MAILBOX", json.dumps(box)[:300])
    if not box:
        jdump("result.json", {"error": "mailtm failed"})
        return
    email = box["address"]
    password = gen_password()
    phone = "9" + "".join(random.choice(string.digits) for _ in range(9))
    result.update({"email": email, "password": password, "phone": phone})
    jdump("account.json", {"email": email, "password": password, "mailtm": box})

    # 2) 浏览器注册
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False, args=[
            "--no-sandbox", "--disable-dev-shm-usage", "--disable-blink-features=AutomationControlled",
            "--lang=en-IN"])
        ctx = browser.new_context(locale="en-IN", timezone_id="Asia/Kolkata",
                                  viewport={"width": 1440, "height": 900},
                                  user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                                             "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
        ctx.add_init_script("""
            Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
            window.chrome = { runtime: {} };
            Object.defineProperty(navigator, 'languages', {get: () => ['en-US','en']});
            Object.defineProperty(navigator, 'plugins', {get: () => [1,2,3,4,5]});
        """)
        page = ctx.new_page()
        signup_data = None
        st = None
        out = {}
        for attempt in range(1, 4):
            log(f"=== SIGNUP ATTEMPT {attempt} ===")
            try:
                signup_data, st, out = page_signup(page, email, password, phone, OUT)
            except Exception as e:
                log("SIGNUP_EXC", traceback.format_exc()[-1200:])
            jdump(f"signup_attempt{attempt}.json", {"status": st, "data": signup_data, "out": out})
            if st in (200, 201) and signup_data:
                break
            # 已被注册（重复）也停
            if st == 400 and signup_data and "already" in json.dumps(signup_data).lower():
                break
            page.wait_for_timeout(5000)
        result["signup_status"] = st
        result["signup_resp"] = signup_data
        browser.close()

    # 3) 如果 signup 成功，收 OTP -> verify -> login
    if isinstance(signup_data, dict):
        data = signup_data.get("data") or signup_data.get("Data") or {}

        def pick(d, *names):
            for n in names:
                for k in d:
                    if k.lower() == n.lower():
                        return d[k]
            return None

        pub = pick(data, "publicGuid", "userPublicGuid", "PublicGUID")
        email_guid = pick(data, "emailGuid", "EmailGuid")
        msg_sid = pick(data, "messageSessionId", "MessageSessionId")
        result["publicGuid"] = pub
        result["emailGuid"] = email_guid
        result["messageSessionId"] = msg_sid
        log("CREDS", pub, email_guid, msg_sid)
        if not pub or not email_guid:
            # 猜测 signup 响应字段
            log("NO_GUID_IN_SIGNUP", json.dumps(signup_data)[:500])
            jdump("result.json", result)
            return
        otp = poll_otp(email, box["token"], 180)
        log("OTP", json.dumps(otp)[:300] if otp else None)
        result["otp"] = otp
        if otp:
            code = otp["code"]
            verify_bodies = [
                {"emailOtp": code, "phoneOtp": "", "publicGuid": pub, "emailGuid": email_guid,
                 "smsGuid": "", "deviceId": str(uuid.uuid4())},
                {"EmailOTP": code, "PhoneOTP": "", "UserPublicGuid": pub, "EmailGuid": email_guid,
                 "SmsGuid": "", "DeviceId": str(uuid.uuid4())},
            ]
            for i, b in enumerate(verify_bodies):
                r = api_post("/auth/verify", b)
                log(f"VERIFY{i}", json.dumps(r, ensure_ascii=False)[:1000])
                result[f"verify{i}"] = r
                if r["status"] in (200, 201):
                    try:
                        vd = json.loads(r["body"])
                    except Exception:
                        vd = {}
                    result["verify_data"] = vd
                    tok = None
                    for kk in ("access_token", "accessToken", "accessToken"):
                        if isinstance(vd, dict):
                            if vd.get(kk):
                                tok = vd[kk]
                            d2 = vd.get("data") or {}
                            if isinstance(d2, dict) and d2.get(kk):
                                tok = d2[kk]
                    if tok:
                        result["access_token"] = tok
                    break
        # 4) login 兜底拿 token（Web 端 login 需要 CaptchaToken，此处仅记录回包）
        login_body = {"Email": email, "Password": password, "platform": "web",
                      "deviceId": uuid.uuid4().hex, "CaptchaToken": ""}
        r = api_post("/auth/login", login_body)
        log("LOGIN", json.dumps(r, ensure_ascii=False)[:800])
        result["login"] = r

    jdump("result.json", result)

    # 5) 若有 token，做只读探测
    tok = result.get("access_token")
    if not tok:
        # 尝试从 login body 中抽 token
        lb = (result.get("login") or {}).get("body", "")
        m = re.search(r'"access_?[Tt]oken"\s*:\s*"([^"]+)"', lb)
        if m:
            tok = m.group(1)
    if tok:
        log("HAVE_TOKEN len", len(tok), tok[:60])
        probes = ["/user/details", "/user-balance", "/user-balance/portfolio", "/mm/balance",
                  "/mm/balance/currency", "/mm/credentials", "/mm/transfer/requests", "/withdraw",
                  "/withdraw/wallet-type", "/basket", "/fee-tier", "/user/settings", "/KYCManagement/hyperverge",
                  "/statement/request", "/ticker/all"]
        pres = {}
        for pth in probes:
            r = api_post(pth, {}, token=tok)
            pres[pth] = r
            log("PROBE", pth, r["status"], r["body"][:400].replace("\n", " "))
        jdump("probes.json", pres)
        result["probes"] = pres
    else:
        log("NO_TOKEN")

    log("KBXRESULT_JSON_BEGIN")
    log(json.dumps(result, ensure_ascii=False, default=str)[:20000])
    log("KBXRESULT_JSON_END")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log("FATAL", traceback.format_exc())
        sys.exit(1)
