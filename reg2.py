#!/usr/bin/env python3
# KoinBX 注册全链路 v2：同 IP 真浏览器取 reCAPTCHA v3 token -> 直调 /auth/signup -> mail.tm 收 OTP -> /auth/verify -> /auth/login -> 只读探测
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


def _members(j):
    if isinstance(j, dict):
        return j.get("hydra:member") or j.get("data") or []
    if isinstance(j, list):
        return j
    return []


def gen_password():
    alphabet = "AaBbCcDdEeFfGgHhKkMmNnPpQqRrSsTtUuVvWwXxYyZz"
    s = "".join(random.choice(alphabet) for _ in range(12))
    return "Kx9!" + s + "@7mQ"


def mailtm_session():
    s = requests.Session()
    s.headers.update({"Content-Type": "application/json", "Accept": "application/json"})
    dom = None
    for _ in range(3):
        try:
            r = s.get("https://api.mail.tm/domains", timeout=30)
            log("MAILTM_DOMAINS_RAW", r.status_code, r.text[:200])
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


def poll_otp(mtok, timeout_s=240):
    h = {"Authorization": f"Bearer {mtok}", "Accept": "application/json"}
    t0 = time.time()
    seen = set()
    while time.time() - t0 < timeout_s:
        try:
            r = requests.get("https://api.mail.tm/messages?page=1", headers=h, timeout=30)
            msgs = _members(r.json())
            log("MAILTM_MSGS", len(msgs), [m.get("subject") for m in msgs if isinstance(m, dict)][:5])
            for m in msgs:
                if not isinstance(m, dict):
                    continue
                mid = m.get("id")
                if mid in seen:
                    continue
                if not any(k in json.dumps(m).lower() for k in ("koinbx", "verify", "otp", "code", "koin")):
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
                log("MAIL_BODY", blob[:600].replace("\n", " "))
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


HDR = {"Content-Type": "application/json", "Accept": "application/json", "kbx-platform": PLAT,
       "Origin": "https://authentication.koinbx.com", "Referer": "https://authentication.koinbx.com/"}


def api_post(path, body, token=None, tag=""):
    h = dict(HDR)
    if token:
        h["Authorization"] = f"Bearer {token}"
    try:
        r = requests.post(API + path, json=body, headers=h, timeout=45)
        out = {"status": r.status_code, "body": r.text[:1500],
               "hdrs": {k: v for k, v in r.headers.items() if k.lower() in
                        ("access_token", "refresh_token", "set-cookie", "content-type", "sso_token")}}
        log(f"POST{tag}", path, r.status_code, r.text[:500].replace("\n", " "))
        return out
    except Exception as e:
        log("POST_ERR", path, str(e)[:200])
        return {"status": -1, "body": str(e)[:300]}


RC_JS = """() => new Promise((resolve) => {
  const tryit = (n) => {
    if (window.grecaptcha && window.grecaptcha.execute) {
      try {
        window.grecaptcha.ready(() => {
          window.grecaptcha.execute('%s', {action: 'register'}).then(t => resolve({ok:true, token:t}))
            .catch(e => resolve({ok:false, err:String(e)}));
        });
      } catch (e) { resolve({ok:false, err:String(e)}); }
    } else if (n > 0) { setTimeout(() => tryit(n-1), 1000); }
    else resolve({ok:false, err:'grecaptcha undefined'});
  };
  tryit(25);
})""" % SITEKEY

LOGIN_RC_JS = RC_JS.replace("'register'", "'login'")


def grab_token(page, js):
    for i in range(3):
        try:
            r = page.evaluate(js)
            if isinstance(r, dict) and r.get("ok") and r.get("token"):
                log("RC_TOKEN_OK", i, len(r["token"]))
                return r["token"]
            log("RC_TOKEN_FAIL", i, str(r)[:200])
        except Exception as e:
            log("RC_TOKEN_EXC", str(e)[:200])
        page.wait_for_timeout(3000)
    return None


def pick(d, *names):
    if not isinstance(d, dict):
        return None
    for n in names:
        for k in d:
            if k.lower() == n.lower():
                return d[k]
    return None


def main():
    result = {"ts": time.time()}
    log("START", time.strftime("%F %T"))
    try:
        log("EGRESS", requests.get("https://api.ipify.org?format=json", timeout=20).text)
    except Exception as e:
        log("IPERR", e)
    # 检查 app configuration（判断非印度区是否只需邮箱）
    try:
        r = requests.get(API + "/auth/app/configuration", headers=HDR, timeout=30)
        log("APPCFG", r.status_code, r.text[:800])
        jdump("appcfg.json", {"status": r.status_code, "body": r.text[:4000]})
    except Exception as e:
        log("APPCFG_ERR", str(e)[:200])

    box = mailtm_session()
    result["mailbox"] = box
    if not box:
        jdump("result.json", {"error": "mailtm failed"})
        return
    email = box["address"]
    password = gen_password()
    phone = "9" + "".join(random.choice(string.digits) for _ in range(9))
    result.update({"email": email, "password": password, "phone": phone})
    jdump("account.json", {"email": email, "password": password, "mailtm": box})

    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage",
                                                         "--disable-blink-features=AutomationControlled",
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
        page.goto("https://authentication.koinbx.com/register", wait_until="domcontentloaded", timeout=90000)
        page.wait_for_timeout(6000)
        log("TITLE", page.title())
        # 人机轨迹
        for _ in range(10):
            page.mouse.move(random.randint(100, 1300), random.randint(100, 700), steps=12)
            page.wait_for_timeout(random.randint(150, 400))
        try:
            page.screenshot(path=os.path.join(OUT, "register.png"), full_page=True)
        except Exception:
            pass

        # 尝试 1: 直调 signup（页面内取 token、同 IP 提交）
        for attempt in range(1, 4):
            log(f"=== DIRECT SIGNUP ATTEMPT {attempt} ===")
            tok = grab_token(page, RC_JS)
            result.setdefault("rc_tokens", []).append(bool(tok))
            if not tok:
                page.reload(wait_until="domcontentloaded")
                page.wait_for_timeout(6000)
                continue
            body = {"Email": email, "PhoneNumberWithoutCode": phone, "CountryCallingCode": "+91",
                    "PhoneNumber": phone, "PasswordHash": password, "CaptchaToken": tok}
            r = api_post("/auth/signup", body, tag="SIGNUP")
            result["signup"] = r
            jdump(f"signup{attempt}.json", {"body": body, "resp": r})
            low = r["body"].lower()
            if r["status"] in (200, 201, 202) or "already" in low or "verify" in low:
                break
            if "network" in low:
                log("NETWORK_BLOCKED_THIS_EGRESS")
                break
            page.wait_for_timeout(4000)

        signup = result.get("signup") or {}
        sjson = None
        try:
            sjson = json.loads(signup.get("body", ""))
        except Exception:
            sjson = None
        data = {}
        if isinstance(sjson, dict):
            data = sjson.get("data") or sjson.get("Data") or sjson
        pub = pick(data, "publicGuid", "userPublicGuid", "PublicGUID")
        email_guid = pick(data, "emailGuid", "EmailGuid")
        msg_sid = pick(data, "messageSessionId", "MessageSessionId", "sessionId")
        result.update({"publicGuid": pub, "emailGuid": email_guid, "messageSessionId": msg_sid})
        log("CREDS", pub, email_guid, msg_sid)

        # 收 OTP -> verify
        if pub or email_guid:
            otp = poll_otp(box["token"], 240)
            result["otp"] = otp
            log("OTP_GOT", bool(otp))
            if otp:
                code = otp["code"]
                dev = uuid.uuid4().hex
                bodies = [
                    {"emailOtp": code, "phoneOtp": "", "publicGuid": pub, "emailGuid": email_guid,
                     "smsGuid": "", "deviceId": dev},
                    {"EmailOTP": code, "PhoneOTP": "", "UserPublicGuid": pub, "EmailGuid": email_guid,
                     "SmsGuid": "", "DeviceId": dev},
                    {"EmailOTP": code, "EmailGuid": email_guid, "UserPublicGuid": pub},
                    {"emailOtp": code, "emailGuid": email_guid, "userPublicGuid": pub},
                ]
                for i, b in enumerate(bodies):
                    r = api_post("/auth/verify", b, tag=f"V{i}")
                    result[f"verify{i}"] = r
                    if r["status"] in (200, 201):
                        try:
                            vj = json.loads(r["body"])
                        except Exception:
                            vj = {}
                        result["verify_data"] = vj
                        dd = vj.get("data") if isinstance(vj, dict) else None
                        for src in (vj, dd if isinstance(dd, dict) else {}):
                            for kk in ("access_token", "accessToken", "token", "jwt"):
                                if isinstance(src, dict) and src.get(kk):
                                    result["access_token"] = src[kk]
                        break

        # login 兜底（页面内取 login 动作的 token）
        page.goto("https://authentication.koinbx.com/login", wait_until="domcontentloaded", timeout=90000)
        page.wait_for_timeout(6000)
        ltok = grab_token(page, LOGIN_RC_JS)
        dev = uuid.uuid4().hex
        for lb in (
            {"Email": email, "Password": password, "platform": "web", "deviceId": dev, "CaptchaToken": ltok or ""},
            {"email": email, "password": password, "platform": "web", "deviceId": dev, "captchaToken": ltok or ""},
            {"Email": email, "Password": password, "platform": "web", "deviceId": dev},
        ):
            r = api_post("/auth/login", lb, tag="LOGIN")
            result.setdefault("login_tries", []).append(r)
            if r["status"] in (200, 201):
                result["login"] = r
                try:
                    lj = json.loads(r["body"])
                except Exception:
                    lj = {}
                for src in (lj, (lj.get("data") or {}) if isinstance(lj, dict) else {}):
                    for kk in ("access_token", "accessToken", "token", "jwt"):
                        if isinstance(src, dict) and src.get(kk) and not result.get("access_token"):
                            result["access_token"] = src[kk]
                break
        browser.close()

    jdump("result.json", result)

    tok = result.get("access_token")
    if not tok:
        blob = json.dumps(result)[:]
        m = re.search(r'"(?:access_?[Tt]oken|accessToken|token)"\s*:\s*"([A-Za-z0-9_\-\.]{40,})"', blob)
        if m:
            tok = m.group(1)
    if tok:
        log("HAVE_TOKEN len", len(tok), tok[:60])
        result["access_token"] = tok
        jdump("result.json", result)
        probes = ["/user/details", "/user-balance", "/user-balance/portfolio", "/mm/balance",
                  "/mm/balance/currency", "/mm/credentials", "/mm/transfer/requests", "/mm/transfer/currency",
                  "/withdraw", "/withdraw/wallet-type", "/basket", "/fee-tier", "/user/settings",
                  "/KYCManagement/hyperverge", "/KYCManagement/shuftiProAccess", "/statement/request",
                  "/ticker/all", "/auth/validateSessionID"]
        pres = {}
        for pth in probes:
            pres[pth] = api_post(pth, {}, token=tok, tag="PROBE")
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
        jdump("fatal.json", {"tb": traceback.format_exc()})
        sys.exit(1)
