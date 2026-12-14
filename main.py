
from pathlib import Path

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from modules import (
    ai_explanation,
    content_extractor,
    domain_verifier,
    history,
    language_support,
    ml_detection,
    qr_scanner,
    risk_score,
    trap_detector,
    whatsapp_share,
)
from modules.content_analysis import analyse_content
from modules.https_checker import uses_https
from modules.keyword_detection import find_keywords
from modules.url_checker import url_indicators, validate_url


BASE = Path(__file__).resolve().parent

app = FastAPI(title="Fake Government Scheme Website Detector")

app.mount(
    "/static",
    StaticFiles(directory=BASE / "static"),
    name="static",
)

templates = Jinja2Templates(directory=BASE / "templates")


def page(request, name, lang, status=200, **data):
    lang = lang if lang in language_support.LANGUAGES else "en"

    data.update(
        t=language_support.get_text(lang),
        lang=lang,
        languages=language_support.LANGUAGES,
    )

    return templates.TemplateResponse(
        request,
        name,
        data,
        status_code=status,
    )


def scan_website(url, content="", fetch=False, scan_source="url"):

    title, extracted, form_labels = (
        content_extractor.extract_details(url)
        if fetch
        else ("", None, [])
    )

    text = (content + " " + (extracted or "")).strip()
    full_text = (text + " " + " ".join(form_labels)).strip()

    keywords = find_keywords(url, full_text)

    traps = trap_detector.detect_traps(text, form_labels)

    patterns = analyse_content(full_text)

    scored_patterns = analyse_content(full_text, keywords)

    unique_traps = trap_detector.filter_unscored_traps(
        traps,
        keywords,
    )

    trap_groups = {
        trap_detector.TRAP_GROUPS[t]
        for t in unique_traps
        if t in trap_detector.TRAP_GROUPS
    }

    scored_patterns = [
        p for p in scored_patterns
        if p not in trap_groups
    ]

    flags = url_indicators(url)

    probability = ml_detection.predict(url)

    https = uses_https(url)

    score, level, parts = risk_score.calculate(
        keywords,
        scored_patterns,
        probability,
        https,
        flags,
        unique_traps,
    )

    signals = (
        len(keywords)
        + len(scored_patterns)
        + len(flags)
        + len(unique_traps)
    )

    result = dict(
        url=url,
        keywords=keywords,
        patterns=patterns,
        traps=traps,
        form_labels_count=len(form_labels),
        url_flags=flags,
        probability=probability,
        https=https,
        score=score,
        level=level,
        parts=parts,
        has_text=bool(full_text),
        title=title,
        fetched=None if not fetch else extracted is not None,
        signals=signals,
        scan_source="qr" if scan_source == "qr" else "url",
    )

    domain_info = domain_verifier.verify_domain(url)

    result.update(
        domain_verified=domain_info["verified"],
        verified_domain=domain_info["verified_domain"],
        portal_name=domain_info["portal_name"],
        matched_host=domain_info["matched_host"],
        match_type=domain_info["match_type"],
    )

    result["verdict"] = ai_explanation.verdict(result)

    result_category = domain_verifier.classify_result(
        result["verdict"],
        domain_info,
    )

    result.update(
        result_category=result_category,
        open_allowed=domain_verifier.is_safe_to_open(
            url,
            domain_info,
            result_category,
        ),
    )

    return result


def _render_result(request, lang, result, content=""):

    lang_code = (
        lang
        if lang in language_support.LANGUAGES
        else "en"
    )

    t = language_support.get_text(lang_code)

    reasons, advice = ai_explanation.explain(t, result)

    wa_message = whatsapp_share.build_whatsapp_message(
        result,
        lang_code,
        t,
        reasons,
    )

    wa_url = whatsapp_share.whatsapp_share_url(wa_message)

    return page(
        request,
        "result.html",
        lang_code,
        r=result,
        reasons=reasons,
        advice=advice,
        content=content,
        wa_message=wa_message,
        wa_url=wa_url,
    )


@app.api_route("/", methods=["GET", "POST"])
def home(
    request: Request,
    lang: str = "en",
    form_lang: str = Form("", alias="lang"),
    url: str = Form(""),
    content: str = Form(""),
):
    return page(
        request,
        "index.html",
        form_lang or lang,
        url=url,
        content=content,
        error=None,
        qr_result=None,
    )


@app.post("/scan")
def scan(
    request: Request,
    url: str = Form(""),
    content: str = Form(""),
    lang: str = Form("en"),
    fetch: str = Form(""),
    switch: str = Form(""),
    scan_source: str = Form("url"),
):
    valid, url = validate_url(url)

    error = (
        "invalid"
        if not valid
        else "too_long"
        if len(content) > 20000
        else None
    )

    if error:
        return page(
            request,
            "index.html",
            lang,
            400,
            url=url,
            content=content,
            error=error,
            qr_result=None,
        )

    try:
        result = scan_website(
            url,
            content,
            bool(fetch),
            scan_source=scan_source,
        )
    except Exception:
        return page(
            request,
            "index.html",
            lang,
            500,
            url=url,
            content=content,
            error="error",
            qr_result=None,
        )

    if not switch:
        try:
            history.save(result)
        except Exception:
            pass

    return _render_result(
        request,
        lang,
        result,
        content=content,
    )


@app.post("/qr-scan")
async def qr_scan(
    request: Request,
    lang: str = Form("en"),
    qr_image: UploadFile | None = File(None),
):

    if qr_image is None or not (qr_image.filename or "").strip():

        qr_res = {
            "ok": False,
            "error": "qr_no_file",
            "entries": [],
            "safe_name": "",
        }

        return page(
            request,
            "index.html",
            lang,
            400,
            url="",
            content="",
            error=None,
            qr_result=qr_res,
        )

    try:
        data = await qr_image.read(
            qr_scanner.MAX_UPLOAD_BYTES + 1
        )

        qr_res = qr_scanner.decode_qr_image(
            data,
            qr_image.filename or "",
        )

    except Exception:

        qr_res = {
            "ok": False,
            "error": "qr_invalid_file",
            "entries": [],
            "safe_name": "",
        }

    status = 200 if qr_res["ok"] else 400

    return page(
        request,
        "index.html",
        lang,
        status,
        url="",
        content="",
        error=None,
        qr_result=qr_res,
    )


@app.get("/history")
def show_history(request: Request, lang: str = "en"):

    return page(
        request,
        "history.html",
        lang,
        rows=history.recent_entries(),
        error=None,
    )


@app.get("/history/{scan_id}")
def view_history_result(
    request: Request,
    scan_id: int,
    lang: str = "en",
):

    record = history.get_scan(scan_id)

    if record is None:
        return page(
            request,
            "history.html",
            lang,
            404,
            rows=history.recent_entries(),
            error="history_not_found",
        )

    return _render_result(
        request,
        lang,
        record,
        content="",
    )


# Delete one selected scan record.
@app.post("/history/{scan_id}/delete")
def delete_history(
    scan_id: int,
    lang: str = "en",
):

    lang = (
        lang
        if lang in language_support.LANGUAGES
        else "en"
    )

    history.delete_scan(scan_id)

    return RedirectResponse(
        f"/history?lang={lang}",
        status_code=303,
    )


# Delete all scan history records.
@app.post("/history/clear")
def clear_history(lang: str = "en"):

    history.clear()

    lang = (
        lang
        if lang in language_support.LANGUAGES
        else "en"
    )

    return RedirectResponse(
        f"/history?lang={lang}",
        status_code=303,
    )


@app.api_route("/about", methods=["GET", "POST"])
def about(
    request: Request,
    lang: str = "en",
    form_lang: str = Form("", alias="lang"),
):

    return page(
        request,
        "about.html",
        form_lang or lang,
    )
