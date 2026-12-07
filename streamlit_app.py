import re
import socket
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
import streamlit as st

st.set_page_config(page_title="TRUST SCAN | كاشف المتاجر الوهمية", page_icon="🛡️", layout="wide")

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap');
html, body, [class*="css"] {font-family:'Cairo',sans-serif;}
.stApp {background:linear-gradient(145deg,#071426 0%,#0b1f38 55%,#102c4b 100%);color:#f4f8ff;}
.block-container {max-width:1100px;padding-top:2rem;}
.hero {background:linear-gradient(120deg,#12365a,#0d2340);border:1px solid #24527b;border-radius:24px;padding:28px;margin-bottom:20px;}
.hero h1 {color:#fff;font-size:2.35rem;margin:0;}
.hero p {color:#bdd3e9;font-size:1rem;margin:.4rem 0 0;}
.panel {background:#102944;border:1px solid #24496c;border-radius:18px;padding:20px;margin:12px 0;}
.metric {font-size:2.4rem;font-weight:800;color:#69c5ff;}
.muted {color:#b7cce0;}
.good {color:#62dda5;font-weight:700}.warn {color:#ffd166;font-weight:700}.bad {color:#ff7777;font-weight:700}
div.stButton>button {background:#1686d9;color:white;border:0;border-radius:12px;font-weight:700;min-height:3rem;}
div.stButton>button:hover {background:#279be9;color:white;border:0;}
input {direction:ltr;text-align:left;}
footer {visibility:hidden;}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

if "history" not in st.session_state:
    st.session_state.history = []

def normalize_url(raw):
    raw = raw.strip()
    if not raw:
        raise ValueError("أدخل رابط المتجر أولاً.")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    p = urlparse(raw)
    if not p.hostname or "." not in p.hostname:
        raise ValueError("الرابط غير صحيح. مثال: https://example.com")
    if p.scheme not in ("http", "https"):
        raise ValueError("يسمح فقط بروابط HTTP وHTTPS.")
    if p.username or p.password:
        raise ValueError("الرابط يحتوي بيانات دخول غير مسموحة.")
    if p.port and p.port not in (80, 443):
        raise ValueError("المنافذ غير القياسية غير مدعومة.")
    return raw, p

def public_domain_check(host):
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = sorted({x[4][0] for x in infos})
        if not ips:
            return None, "تعذر العثور على عنوان IP للنطاق."
        for ip in ips:
            obj = ipaddress.ip_address(ip)
            if not obj.is_global:
                return None, "النطاق يحل إلى عنوان خاص أو غير عام؛ تم إيقاف الفحص لحماية الخادم."
        return ips, None
    except Exception:
        return None, "تعذر حل اسم النطاق حالياً."

def get_domain_age(host):
    try:
        # RDAP is a public registration-data protocol; only the hostname is queried.
        response = requests.get("https://rdap.org/domain/" + host, timeout=7,
                                headers={"User-Agent":"TRUST-SCAN-academic/1.0"})
        if response.status_code != 200:
            return None
        data = response.json()
        dates = []
        for event in data.get("events", []):
            if event.get("eventAction", "").lower() in ("registration", "registered"):
                try:
                    dates.append(datetime.fromisoformat(event["eventDate"].replace("Z","+00:00")))
                except Exception:
                    pass
        if not dates:
            return None
        age = (datetime.now(timezone.utc) - min(dates)).days
        return max(age, 0)
    except Exception:
        return None

def scan(raw, store_name='', store_phone='', store_address=''):
    url, parsed = normalize_url(raw)
    host = (parsed.hostname or "").lower().strip(".")
    score = 0
    findings = []
    ips, err = public_domain_check(host)
    if err:
        findings.append(("تعذر التحقق من DNS", err, "warn"))
    else:
        findings.append(("فحص DNS", "تم العثور على عنوان عام للنطاق.", "good"))

    if parsed.scheme != "https":
        score += 15
        findings.append(("الاتصال غير مشفر", "الرابط يستخدم HTTP بدلاً من HTTPS.", "warn"))
    else:
        findings.append(("HTTPS", "الرابط يستخدم اتصال HTTPS؛ هذا لا يثبت موثوقية المتجر.", "good"))

    if len(host) > 28:
        score += 8
        findings.append(("اسم نطاق طويل", "اسم النطاق أطول من المعتاد وقد يستحق التدقيق.", "warn"))
    if "xn--" in host:
        score += 20
        findings.append(("نطاق بصيغة Punycode", "قد يخفي أحرفاً متشابهة بصرياً؛ تحقق من اسم النطاق.", "warn"))
    if re.search(r"\d{5,}", host):
        score += 10
        findings.append(("أرقام كثيرة في النطاق", "وجود سلسلة طويلة من الأرقام في اسم النطاق.", "warn"))
    suspicious_words = ("login", "verify", "secure", "update", "wallet", "gift", "free", "bonus", "discount", "support")
    found_words = [w for w in suspicious_words if w in host]
    if found_words:
        score += min(15, 5 * len(found_words))
        findings.append(("كلمات تستحق الانتباه", "ظهرت كلمات قد تُستخدم في روابط التصيد: " + ", ".join(found_words), "warn"))
    if host.count("-") >= 3:
        score += 8
        findings.append(("شرطات متعددة", "اسم النطاق يحتوي على عدة شرطات.", "warn"))
    if parsed.path.count("/") > 4 or len(parsed.query) > 100:
        score += 5
        findings.append(("رابط معقد", "المسار أو معاملات الرابط طويلة/معقدة.", "warn"))

    age = get_domain_age(host)
    if age is not None:
        if age < 30:
            score += 25
            findings.append(("عمر النطاق حديث جداً", f"عمر النطاق التقريبي {age} يوماً.", "bad"))
        elif age < 180:
            score += 12
            findings.append(("نطاق حديث", f"عمر النطاق التقريبي {age} يوماً.", "warn"))
        else:
            findings.append(("عمر النطاق", f"عمر النطاق التقريبي {age} يوماً.", "good"))
    else:
        findings.append(("عمر النطاق", "لم تتوفر بيانات تسجيل موثوقة لهذا النطاق.", "warn"))

    score = min(score, 100)
    level = "مخاطر مرتفعة" if score >= 55 else "يحتاج إلى الحذر" if score >= 25 else "مؤشرات منخفضة"
    color = "bad" if score >= 55 else "warn" if score >= 25 else "good"
    return {"url":url,"host":host,"score":score,"level":level,"color":color,"findings":findings,
            "store_name":store_name.strip(),"store_phone":store_phone.strip(),"store_address":store_address.strip(),
            "checked":datetime.now().strftime("%Y-%m-%d %H:%M"),"age":age}

st.markdown("""
<div class="hero" dir="rtl">
  <h1>🛡️ TRUST SCAN</h1>
  <p>كاشف مؤشرات المتاجر والروابط الإلكترونية المشبوهة</p>
  <p>أداة أكاديمية تساعدك على تقييم بعض العلامات التقنية قبل التعامل مع المتجر.</p>
</div>
""", unsafe_allow_html=True)

left, right = st.columns([1.45, 1], gap="large")
with left:
    st.markdown('<div class="panel" dir="rtl"><h3>🔎 فحص رابط متجر</h3><p class="muted">أدخل رابط الموقع المراد تحليله.</p></div>', unsafe_allow_html=True)
    store_name = st.text_input("اسم المتجر (اختياري)", placeholder="مثال: متجر النور")
    store_phone = st.text_input("رقم هاتف المتجر (اختياري)", placeholder="+9647xxxxxxxxx أو 07xxxxxxxxx")
    store_address = st.text_input("عنوان المتجر (اختياري)", placeholder="المحافظة، المنطقة، الشارع")
    url_input = st.text_input("رابط المتجر", placeholder="https://example.com", label_visibility="collapsed")
    c1, c2 = st.columns([1,1])
    with c1:
        do_scan = st.button("ابدأ الفحص الآن", use_container_width=True)
    with c2:
        if st.button("مسح الحقل", use_container_width=True):
            st.session_state.pop("last_result", None)
            st.rerun()
    st.caption("يمكن تجربة example.com أو wikipedia.org كأمثلة عامة. النتائج ليست حكماً نهائياً على المتجر.")
with right:
    st.markdown("""
    <div class="panel" dir="rtl">
    <h3>ℹ️ كيف يعمل البرنامج؟</h3>
    <p class="muted">يفحص بنية الرابط، نوع الاتصال، DNS، وبعض خصائص اسم النطاق، ويحاول معرفة عمر تسجيله عبر خدمة RDAP العامة.</p>
    <hr style="border-color:#24496c">
    <p class="good">🟢 مؤشرات منخفضة: لم تظهر علامات كثيرة.</p>
    <p class="warn">🟡 يحتاج إلى الحذر: ظهرت بعض العلامات.</p>
    <p class="bad">🔴 مخاطر مرتفعة: ظهرت عدة علامات تستحق التوقف والتحقق.</p>
    </div>
    """, unsafe_allow_html=True)

if do_scan:
    try:
        with st.spinner("جارٍ تحليل الرابط..."):
            result = scan(url_input, store_name, store_phone, store_address)
        st.session_state.last_result = result
        st.session_state.history.insert(0, result)
        st.session_state.history = st.session_state.history[:10]
    except Exception as e:
        st.error(str(e))

result = st.session_state.get("last_result")
if result:
    st.markdown("---")
    st.markdown('<div class="panel" dir="rtl"><h2>📊 نتيجة التحليل</h2></div>', unsafe_allow_html=True)
    a,b,c = st.columns(3)
    with a:
        st.markdown(f'<div class="panel" dir="rtl"><div class="muted">مؤشر المخاطر</div><div class="metric">{result["score"]}/100</div></div>', unsafe_allow_html=True)
    with b:
        st.markdown(f'<div class="panel" dir="rtl"><div class="muted">التقييم</div><h2 class="{result["color"]}">{result["level"]}</h2></div>', unsafe_allow_html=True)
    with c:
        st.markdown(f'<div class="panel" dir="rtl"><div class="muted">النطاق</div><h3 dir="ltr">{result["host"]}</h3></div>', unsafe_allow_html=True)
    st.progress(result["score"])
    st.markdown('<div class="panel" dir="rtl"><h3>بيانات المتجر المدخلة</h3></div>', unsafe_allow_html=True)
    st.write("**اسم المتجر:** " + (result["store_name"] or "لم يُدخل"))
    st.write("**رقم الهاتف:** " + (result["store_phone"] or "لم يُدخل"))
    st.write("**العنوان:** " + (result["store_address"] or "لم يُدخل"))
    st.caption("ملاحظة: هذه بيانات أدخلها المستخدم؛ لا يتحقق البرنامج من ملكيتها أو صحتها، ولا يعتبر وجودها دليلاً على موثوقية المتجر.")
    st.markdown('<div class="panel" dir="rtl"><h3>الأسباب والمؤشرات</h3></div>', unsafe_allow_html=True)
    for title, desc, kind in result["findings"]:
        st.markdown(f'<div class="panel" dir="rtl"><b class="{kind}">{title}</b><br><span class="muted">{desc}</span></div>', unsafe_allow_html=True)
    report = f"""TRUST SCAN - تقرير فحص
اسم المتجر: {result['store_name'] or 'غير متوفر'}
رقم الهاتف: {result['store_phone'] or 'غير متوفر'}
العنوان: {result['store_address'] or 'غير متوفر'}
الرابط: {result['url']}
النطاق: {result['host']}\nمؤشر المخاطر: {result['score']}/100\nالتقييم: {result['level']}\nوقت الفحص: {result['checked']}\n\nالمؤشرات:\n""" + "\n".join(f"- {x}: {y}" for x,y,_ in result["findings"]) + "\n\nتنبيه: هذا تقييم إرشادي لمؤشرات تقنية وليس إثباتاً أن الموقع احتيالي أو آمن."
    st.download_button("⬇️ تنزيل تقرير الفحص TXT", report, file_name="trust_scan_report.txt", mime="text/plain")
    st.caption("تنبيه مهم: النتيجة تقديرية وتعتمد على مؤشرات محدودة. HTTPS أو انخفاض الدرجة لا يعني أن المتجر آمن، وارتفاع الدرجة لا يثبت الاحتيال.")

with st.expander("🕘 سجل آخر عمليات الفحص"):
    if not st.session_state.history:
        st.info("لا توجد عمليات فحص بعد.")
    else:
        for item in st.session_state.history:
            st.write(f"{item['checked']} — {item['host']} — {item['score']}/100 — {item['level']}")

st.markdown("""
<div class="panel" dir="rtl">
<b>إعداد وإشراف أكاديمي</b>
<p class="muted">TRUST SCAN مشروع تعليمي للتوعية بمخاطر المتاجر والروابط المشبوهة. لا تدخل كلمات المرور أو بيانات الدفع في أي رابط غير موثوق.</p>
</div>
""", unsafe_allow_html=True)
