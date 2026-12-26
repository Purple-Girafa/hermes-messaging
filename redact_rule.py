
""

from __future__ import annotations

import difflib
import random
import re

SCHEMA_VERSION = 2




SECRET_SEED = "nats-r2-redact-corpus-v1"



_ALNUM = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ234567"
_B36 = "0123456789abcdefghijklmnopqrstuvwxyz"
_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_B64 = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_"






MASK_PARTIAL = r"\.\.\."
MASK_STARS = r"\*{3,}"
MASK_PEM = r"\[REDACTED PRIVATE KEY\]"






MASK_PEM_TEXT = "[REDACTED PRIVATE KEY]"




REVEAL_PARTIAL = 10
REVEAL_NONE = 0













REVEAL_BASIS = "body-chars-in-reveal-span-excluding-fixed-prefix"


def surviving_window_total(text: str, body_text: str) -> int:
    ""
    if not text or not body_text:
        return 0
    fwd = sum(len(w) for w in maximal_windows(text, body_text))
    rev = sum(len(w) for w in maximal_windows(text, body_text[::-1]))
    return fwd + rev



def entry_span(entry_id: str) -> str | None:
    ""
    if entry_id in FAMILIES:
        return secret_body(entry_id)
    for v in VARIANTS:
        if v["id"] == entry_id:
            return v.get("body") or secret_body(v["family"])
    return None


def _rng(key: str) -> random.Random:
    return random.Random(f"{SECRET_SEED}:{key}")


def body(key: str, n: int, alphabet: str = _ALNUM) -> str:
    ""
    rng = _rng(key)
    out = "".join(rng.choice(alphabet) for _ in range(n))
    assert len(set(out)) > 1 or n <= 1, f"body({key!r}) degenerated to filler"
    return out



















ESCAPE_LOOKBEHIND = (r"(?:(?<=\\[nrtbfv0])|(?<=\\x[0-9A-Fa-f]{2})"
                     r"|(?<=%[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4}))")







REFERENCE_PREFIX_PATTERNS: tuple[str, ...] = (
    r"sk-[A-Za-z0-9_-](?:\.?[A-Za-z0-9_-]){9,}",
    r"ctx7sk-[A-Za-z0-9_-]{10,}",
    r"ghp_[A-Za-z0-9]{10,}",
    r"github_pat_[A-Za-z0-9_]{10,}",
    r"gho_[A-Za-z0-9]{10,}",
    r"ghu_[A-Za-z0-9]{10,}",
    r"ghs_[A-Za-z0-9]{10,}",
    r"ghr_[A-Za-z0-9]{10,}",
    r"xapp-\d+-[A-Za-z0-9-]{10,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"AIza[A-Za-z0-9_-]{30,}",
    r"pplx-[A-Za-z0-9]{10,}",
    r"fal_[A-Za-z0-9_-]{10,}",
    r"fc-[A-Za-z0-9]{10,}",
    r"bb_live_[A-Za-z0-9_-]{10,}",
    r"gAAAA[A-Za-z0-9_=-]{20,}",
    r"AKIA[A-Z0-9]{16}",
    r"sk_live_[A-Za-z0-9]{10,}",
    r"sk_test_[A-Za-z0-9]{10,}",
    r"rk_live_[A-Za-z0-9]{10,}",
    r"SG\.[A-Za-z0-9_-]{10,}",
    r"hf_[A-Za-z0-9]{10,}",
    r"r8_[A-Za-z0-9]{10,}",
    r"npm_[A-Za-z0-9]{10,}",
    r"pypi-[A-Za-z0-9_-]{10,}",
    r"dop_v1_[A-Za-z0-9]{10,}",
    r"doo_v1_[A-Za-z0-9]{10,}",
    r"am_(?:org_)?[A-Za-z0-9]{20,}",
    r"sk_[A-Za-z0-9_]{10,}",
    r"tvly-[A-Za-z0-9]{10,}",
    r"exa_[A-Za-z0-9]{10,}",
    r"gsk_[A-Za-z0-9]{10,}",
    r"syt_[A-Za-z0-9]{10,}",
    r"retaindb_[A-Za-z0-9]{10,}",
    r"hsk-[A-Za-z0-9]{10,}",
    r"mem0_[A-Za-z0-9]{10,}",
    r"brv_[A-Za-z0-9]{10,}",
    r"xai-[A-Za-z0-9]{30,}",
    r"ntn_[A-Za-z0-9]{10,}",
    r"fw-[A-Za-z0-9]{30,}",
    r"fw_[A-Za-z0-9]{30,}",
    r"fpk_[A-Za-z0-9]{30,}",
    r"glpat-[A-Za-z0-9_\-]{10,}",
    r"gloas-[A-Za-z0-9_\-]{10,}",
    r"gldt-[A-Za-z0-9_\-]{10,}",
    r"glrt-[A-Za-z0-9_.\-]{10,}",
    r"glrtr-[A-Za-z0-9_.\-]{10,}",
    r"glcbt-[A-Za-z0-9_\-]{10,}",
    r"glptt-[A-Za-z0-9_\-]{10,}",
    r"glft-[A-Za-z0-9_\-]{10,}",
    r"glimt-[A-Za-z0-9_\-]{10,}",
    r"glagent-[A-Za-z0-9_\-]{10,}",
    r"glsoat-[A-Za-z0-9_\-]{10,}",
    r"glffct-[A-Za-z0-9_\-]{10,}",
    r"glwt-[A-Za-z0-9_\-]{10,}",
    r"GR1348941[A-Za-z0-9_\-]{10,}",
    r"pk-lf-[A-Za-z0-9\-]{8,}",
)






LABEL_WORDS = r"pass|pw|secret|token|apikey|accesskey|privatekey|credential"
LABEL_SEP = r"""["']?\s{0,256}(?::=|=>|[:=])"""





















_RUN_END = r"(?![A-Za-z0-9_.\-])"
_SEP_AHEAD = _RUN_END + r"""["']?\s{0,256}[:=]"""








_UPPER_IDENT_LABEL = (r"(?<![A-Za-z0-9_])(?=(?:[A-Z0-9_]{0,63}_)?"
                      r"(?:PASS(?:WORD|WD|PHRASE)?|PWD?|SECRET|TOKEN|CREDENTIALS?|KEY|AUTH)"
                      r"(?![A-Z0-9]))[A-Z0-9_]{1,129}")
LABEL_LOOSE = (r"(?:(?:(?<=[_.\-])(?i:" + LABEL_WORDS + r"|password|passwd|passphrase"
               r"|pwd|credentials|key|auth)"
               r"|(?:PASS(?:WORD|WD|PHRASE)?|PWD?|SECRET|TOKEN|CREDENTIALS?|KEY|AUTH)"
               r"(?![A-Za-z0-9_.\-]{18})(?=[A-Z0-9_]{0,17}" + _SEP_AHEAD + r")(?:_[A-Z0-9_]{0,16})?"
               r"|" + _UPPER_IDENT_LABEL + r")" + _RUN_END + r")")







LABEL_STRICT = (r"(?:(?i:" + LABEL_WORDS + r")(?![A-Za-z0-9_.\-]{25})(?=[A-Za-z0-9_.\-]{0,24}"
                + _SEP_AHEAD + r")"
                r"[A-Za-z0-9_.\-]{0,24}" + _RUN_END + r")")
















_LABELS = r"(?:" + LABEL_LOOSE + r"|" + LABEL_STRICT + r")"
_DQ_BODY = r'(?:[^"\\\n]|\\.)'
_SQ_BODY = r"(?:[^'\\\n]|\\.)"








_DQ_RUN = r'''(?=[^"\\\n]|\\.)[^"\\\n]*(?:\\.[^"\\\n]*){0,32}'''
_SQ_RUN = r'''(?=[^'\\\n]|\\.)[^'\\\n]*(?:\\.[^'\\\n]*){0,32}'''
_CLOSED_QUOTE = r'(?:"' + _DQ_RUN + r'"|' + "'" + _SQ_RUN + r"')"






_QUOTE_AHEAD = (r"(?:" + _CLOSED_QUOTE + r'''|"(?=(?:[^"\\\n]*\\.){33})'''
                + r"""|'(?=(?:[^'\\\n]*\\.){33}))""")










_SEP_TOKEN = r"(?::=|=>|[:=])"
_STRICT_NEXT = r"(?=" + _QUOTE_AHEAD + r"|\S{8})"
LABEL_STOP = (LABEL_LOOSE + r"""["']?(?:\s{1,256}""" + _SEP_TOKEN + r"|\s{0,256}" + _SEP_TOKEN
              + r"(?=\s|" + _QUOTE_AHEAD + r"))"
              + r"|(?<=[A-Za-z0-9])" + LABEL_STRICT + r"""["']?(?:\s{1,256}""" + _SEP_TOKEN
              + r"|\s{0,256}" + _SEP_TOKEN + r"(?=\s|" + _QUOTE_AHEAD + r"))"
              + r"|(?<![A-Za-z0-9])" + LABEL_STRICT + r"""["']?(?:\s{1,256}""" + _SEP_TOKEN
              + r"\s{0,256}" + _STRICT_NEXT
              + r"|" + _SEP_TOKEN + r"(?:\s{1,256}" + _STRICT_NEXT + r"|(?=" + _QUOTE_AHEAD + r")))")




















_BEARER_CLS = r"[A-Za-z0-9._~+/=\-]"







SCHEME_STOP = (r"(?i:bearer)\s+" + _BEARER_CLS + r"{12}"
               r"|(?i:(?:proxy-)?authorization)\s*:\s*(?:[A-Za-z][\w.+-]{0,64}\s+\S"
               r"""|(?![A-Za-z][\w.+-]{0,64}\s)[^\s"'])"""
               r"|(?i:author)\s*:\s*(?:(?i:basic)\s+\S{8}|(?i:bearer)\s+" + _BEARER_CLS + r")")



ESCAPE_SEQ = r"(?:\\[nrtbfv0]|\\x[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4})"


VALUE_STOP = (LABEL_STOP + "|" + SCHEME_STOP + "|" + ESCAPE_SEQ
              + r"(?=" + LABEL_STOP + "|" + SCHEME_STOP + r")")












TOKEN_STOP = SCHEME_STOP + r"|\d{8,16}:[-A-Za-z0-9_]{30}"









def _lazy_run(stop: str) -> str:
    ""
    return r"\S*?(?=" + stop + r"|(?!\S))"
















_ESCAPE_HEAVY = (r'''(?:"(?=(?:[^"\\\n]*\\.){33})'''
                 r'''|'(?=(?:[^'\\\n]*\\.){33}))[^\n]*''')
_CONT_SEP = r"\s{0,256}(?::=|=>|[:=])"
_CONT_PAIR = (r"(?:" + _CONT_SEP + r"\s{0,256}(?:" + _CLOSED_QUOTE + r"|" + _ESCAPE_HEAVY
              + r"|(?!" + VALUE_STOP + r")\S" + _lazy_run(VALUE_STOP) + r"))")






_QUOTED_CONTINUATION = _CONT_PAIR + r"{0,64}(?:(?=" + _CONT_SEP + r")[^\n]*)?"


def tempered(cls: str, quant: str, stop: str, lead: str = "") -> str:
    ""
    if lead:


        lead_chars = {c for c in map(chr, range(32, 127)) if re.fullmatch(lead, c)}
        if any(re.fullmatch(cls, c) for c in lead_chars):
            raise ValueError(f"tempered: lead {lead!r} overlaps class {cls!r}")
    if lead and lead != r"\.?":
        raise ValueError(f"tempered: unsupported lead {lead!r}")
    one = r"(?:" + lead + r"(?!" + stop + r")" + cls + r")"
    end = r"(?!" + one + r")"
    if lead:










        plain_run = "[" + r"\." + cls[1:] + r"*?"
    else:
        plain_run = r"(?:" + cls + r")*?"
    m = re.fullmatch(r"\{(\d+)(,?)(\d*)\}", quant)
    if m is None or m.group(3):
        raise ValueError(f"tempered: unsupported quantifier {quant}")
    n, open_ended = int(m.group(1)), bool(m.group(2))
    head = one + "{" + str(n) + "}" + (plain_run + r"(?=" + end + r")" if open_ended else "")
    if n <= 1:
        return r"(?:" + head + r")"
    return r"(?:" + head + r"|" + one + r"{1," + str(n - 1) + r"}(?=" + lead + r"(?:" + stop + r")))"










def _json_after_quote(q: str) -> str:
    ""
    key = q + r'''[^"'\s]{1,128}''' + q + r"\s{0,256}:"


    elem = q + r'''[^"'\s]{1,128}''' + q
    opener = (r"\[(?:\s{0,256}\[){0,7}\s{0,256}(?:\{\s{0,256}" + key + r"|" + elem
              + r"(?:\s{0,256},\s{0,256}" + elem + r"){0,63}\s{0,256}\]{1,8}(?=\s|$))"
              + r"|\{\s{0,256}" + key)
    return (r"\s{0,256},\s{0,256}" + key
            + r"|(?<![}\]])[}\]]{1,64}(?![}\]])(?=\s|$|,\s{0,256}(?:" + key + r"|"
            + opener + r"))")


def _labelled_tail(floor: str, json_stop: bool = True) -> str:
    ""
    return (r"(" + LABEL_SEP + r"\s*)"
            r"(?!(?:<redacted>|\[REDACTED[^\]\s]*\])(?!\S))"


            r'(?:(")' + _DQ_RUN + r'"' + _QUOTED_CONTINUATION
            + _lazy_run(VALUE_STOP + (r"|" + _json_after_quote('"') if json_stop else ""))
            + r"|(" + "'" + r")" + _SQ_RUN + r"'" + _QUOTED_CONTINUATION
            + _lazy_run(VALUE_STOP + (r"|" + _json_after_quote("'") if json_stop else ""))
            + r"|" + _ESCAPE_HEAVY
            + r"|" + _unquoted_value(floor) + r")")







_FIRST_STOP = SCHEME_STOP + "|" + ESCAPE_SEQ + r"(?=" + SCHEME_STOP + r")"


def _unquoted_value(floor: str) -> str:
    rest = re.fullmatch(r"\{(\d+),\}", floor)
    n = int(rest.group(1)) - 1
    one = r"(?:(?!" + VALUE_STOP + r")\S)"


    short = (r"|" + one + r"{0," + str(n - 1) + r"}(?=" + VALUE_STOP + r")") if n else ""
    return (r"(?:(?!" + _FIRST_STOP + r")\S)(?:" + one + "{" + str(n) + "}"
            + _lazy_run(VALUE_STOP) + short + r")")


def _escaped_prefix_alternation() -> str:



    out = []
    dotted = r"(?:\.?[A-Za-z0-9_-]){9,}"
    for pat in REFERENCE_PREFIX_PATTERNS:
        m = re.fullmatch(r"(.*?)(\[[^\]]+\])(\{\d+,?\d*\})", pat)
        if m:
            out.append(m.group(1) + tempered(m.group(2), m.group(3), TOKEN_STOP))
        elif pat.endswith(dotted):
            out.append(pat[:-len(dotted)]
                       + tempered(r"[A-Za-z0-9_-]", "{9,}", TOKEN_STOP, lead=r"\.?"))
        else:
            raise ValueError(f"reference prefix pattern with an unknown body shape: {pat}")
    return "|".join(out)









_GLPAT_BEARER_LEFT = (r"[^A-Za-z0-9]", r"^", r"\\[nrtbfv0]", r"\\x[0-9A-Fa-f]{2}",
                      r"%[0-9A-Fa-f]{2}", r"\\u[0-9A-Fa-f]{4}")
_GLPAT_BEARER_STEP_ASIDE = "".join(r"(?<!%s(?i:bearer)\s{%d}glpat-)" % (left, n)
                                   for left in _GLPAT_BEARER_LEFT for n in range(1, 9))




_GLPAT_ROUTABLE_TAIL = (r"\.(?:[0-9]{2}\.)?"
                        r"(?![0-9a-z]{0,8}(?:key|pass|pw|token|secret|cred|auth|bearer)[0-9a-z]{0,8}\s*="
                        r"|[0-9a-z]{9}\s*:)"
                        r"[0-9a-z]{9}(?![A-Za-z0-9_-]|\.[A-Za-z0-9_.=-])")


def _split_tail(floor: str) -> str:
    ""
    return (r"""(?:(?=["'])""" + _labelled_tail(floor, json_stop=True)
            + r"""|(?!["'])""" + _labelled_tail(floor, json_stop=False) + r")")


def _labelled_value_replace(branches: int = 3) -> str:
    ""
    per = 7
    labels, seps, quotes = [], [], []
    for b in range(branches):
        base = b * per + 1
        labels.append(base)
        seps += [base + 1, base + 4]
        quotes += [base + 2, base + 3, base + 5, base + 6]
    g = lambda ns: "".join("\\%d" % n for n in ns)  # noqa: E731
    return g(labels) + g(seps) + g(quotes) + "***" + g(quotes)

FAMILIES: dict[str, dict] = {

    "gitlab_pat": {















































        "pattern": (r"glpat-(?:[A-Za-z0-9_-]{27,300}" + _GLPAT_ROUTABLE_TAIL
                    + r"|[A-Za-z0-9_-]{20}"













                    + r"|" + _GLPAT_BEARER_STEP_ASIDE
                    + r"\.\.\.[A-Za-z0-9_-]{4}(?:" + _GLPAT_ROUTABLE_TAIL + r")?"



                    + r"(?![A-Za-z0-9_-])"




                    + r"(?![A-Za-z0-9._%+\-]{0,35}@(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,63}))"),
        "build": ("gl" + "pat-", body("gitlab_pat", 20), ""),



        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },

    "github_pat": {
        "pattern": r"ghp_[A-Za-z0-9]{36}",
        "build": ("gh" + "p_", body("github_pat", 36), ""),
        "mask": None,





        "reveal_max": 6,
        "coverage": "scrubbed",
        "origin": "hermes",
        "note": ("see the case name"),
    },
    "openai_key": {
        "pattern": r"sk-(proj-)?[A-Za-z0-9_-]{16,}",
        "build": ("sk-" + "proj-", body("openai_key", 24), ""),
        "mask": None,





        "reveal_max": 4,
        "coverage": "scrubbed",
        "origin": "hermes",
        "note": ("see the case name"),
    },
    "aws_access_key": {
        "pattern": r"AKIA[0-9A-Z]{16}",
        "build": ("AKIA", body("aws_access_key", 16, _UPPER), ""),
        "mask": None,


        "reveal_max": 6,
        "coverage": "scrubbed",
        "origin": "hermes",
        "note": ("see the case name"),
    },
    "jwt": {
        "pattern": r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}",



        "build": ("", "eyJ" + body("jwt_hdr", 12, _B64) + ".eyJ" +
                  body("jwt_pld", 12, _B64) + "." + body("jwt_sig", 24, _B64), ""),        "mask": None,









        "reveal_max": 12,
        "coverage": "scrubbed",
        "origin": "hermes",
        "note": ("see the case name"),
    },
    "authorization_bearer": {












        "pattern": r"(?i)Author(?:ization)?\s*:\s*Bearer\s+\S{8,}",
        "build": ("Author" + "ization: Bearer ", body("authorization_bearer", 20), ""),
        "mask": None,





        "reveal_max": 0,
        "coverage": "scrubbed",
        "origin": "hermes",
        "note": ("see the case name"),
    },
    "authorization_basic": {









        "pattern": r"(?i)\b(Author(?:ization)?\s*:\s*Basic\s+)\S{8,}",
        "replace": "\\1***",
        "build": ("Author" + "ization: Basic ", body("basic_creds", 24), ""),
        "mask": MASK_STARS,
        "reveal_max": 0,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },
    "pem_private_key": {











        "pattern": (r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
                    r"(?:(?!-----BEGIN)[\s\S]){0,262144}?"
                    r"-----END [A-Z ]*PRIVATE KEY-----"),
        "build": ("-----BEGIN OPEN" + "SSH PRIVATE KEY-----\n",
                  body("pem_private_key", 64, _B64),
                  "\n-----END OPEN" + "SSH PRIVATE KEY-----"),













        "mask": MASK_STARS,
        "reveal_max": 0,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },
    "url_userinfo": {



























































































































        "pattern": (r"(?i)(?:(?<![a-z])([a-z][a-z0-9+.\-]{0,39})|(?=://))://"
                    r"[^\s@:/]{0,512}:(?=[^@]{0,513}@)(?:(?!://)[^\s]){0,512}@"


































                    r"""((?:(?![a-z0-9+.\-]{0,40}://)[^\s/?#"'`<>,;|\\&()%]){0,253})"""),
        "replace": "\\1://***:***@\\2",
        "build": ("https://gitbo" + "t:", body("url_userinfo", 14),
                  "@gitlab.example/repo.git"),
        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",




        "note": ("see the case name"),
    },
    "label_assignment": {






        "pattern": (r"(?i)\b(password|passwd|pwd|secret|token|api_key|app_password)"
                    r"\s*[:=]\s*(?!\s*$)[^\s]{12,}"),
        "build": ("password: ", body("label_assignment", 16), ""),
        "mask": None,



        "reveal_max": 0,
        "coverage": "scrubbed",
        "origin": "hermes",
        "note": ("see the case name"),
    },
    "app_password_labelled": {









        "pattern": r"(?i)\b(app_password)(\s*[:=]\s*)\S{12,}",
        "replace": "\\1\\2***",








        "build": ("app_password: app_pw_", body("app_password_labelled", 12), ""),
        "mask": MASK_STARS,
        "reveal_max": 0,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },

    "bearer_bare": {






















        "pattern": (r"(?:(?:(?<![A-Za-z0-9])|" + ESCAPE_LOOKBEHIND + r")(?i:bearer)\s+"
                    + tempered(r"[A-Za-z0-9._~+/=\-]", "{12,}", TOKEN_STOP)
                    + r"""|(?:(?<=:)|(?<=:\s))(?i:bearer)\s+["']?"""
                    + tempered(r"[A-Za-z0-9._~+/=\-]", "{1,}", TOKEN_STOP)
                    + r"|(?:(?<![A-Za-z0-9])|" + ESCAPE_LOOKBEHIND + r")(?i:bearer)\s+"
                    r"[A-Za-z0-9._~+/=\-]{1,256}(?=\*\*\*))"),
        "build": ("Bearer ", body("bearer_bare", 20), ""),
        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },
    "vault_kv_token": {
        "pattern": r"hvs\.[A-Za-z0-9_-]{20,}",
        "build": ("hvs.", body("vault_kv_token", 24), ""),        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },
    "vault_service_token": {
        "pattern": r"(?<![A-Za-z0-9_.-])s\.[A-Za-z0-9_-]{20,}",
        "build": ("s.", body("vault_service_token", 24), ""),        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },
    "nkey_seed": {


























        "pattern": (r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4}))"
                    r"S[A-Z2-7]{56,58}(?![A-Za-z0-9])"),
        "build": ("SU", body("nkey_seed", 56, _B32), ""),
        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },
    "email": {







        "pattern": (r"[A-Za-z0-9._%+\-]{1,64}@"
                    r"(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,63}"),
        "build": ("", body("email", 8) + "@" + body("email_dom", 5) + ".corp.example",
                  ""),
        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },

    "labelled_value": {



















































        "pattern": (r"(?:(" + LABEL_LOOSE + r")" + _split_tail("{1,}")
                    + r"|(?<![A-Za-z0-9])(" + LABEL_STRICT + r")" + _split_tail("{8,}")
                    + r"|(?<=[A-Za-z0-9])(" + LABEL_STRICT + r")" + _split_tail("{1,}") + r")"),


        "replace": _labelled_value_replace(),
        "build": ("password=", body("labelled_value", 20), ""),
        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },
    "escaped_prefix_token": {









        "pattern": (ESCAPE_LOOKBEHIND + r"(?![A-Za-z0-9._%+\-]{1,64}@"
                    r"(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,63})"
                    r"(?:" + _escaped_prefix_alternation() + r")"),
        "build": ("gh" + "p_", body("escaped_prefix_token", 36), ""),
        "mask": MASK_STARS,
        "reveal_max": REVEAL_NONE,
        "coverage": "scrubbed",
        "origin": "fleet",
        "note": ("see the case name"),
    },

    "authentik_app_password": {





        "pattern": r"app_pw_[A-Za-z0-9]{12}",
        "build": ("app_pw_", body("authentik_app_password", 12), ""),
        "mask": None,
        "reveal_max": None,
        "coverage": "known-gap",
        "origin": "fleet",
        "note": ("see the case name"),
        "limitation": ("see the case name"),
    },

    "prose_must_survive": {




        "pattern": r"[^\s]+",
        "build": ("", "the token is rotated weekly", ""),
        "mask": None,
        "reveal_max": None,
        "coverage": "passthrough",
        "origin": "spec",
        "note": ("see the case name"),
    },
}





VARIANTS: list[dict] = [








    {"id": "bearer_in_header", "family": "bearer_bare",
     "line": "curl -H 'Author" + "ization: Bearer " + body("bearer_in_header", 24) + "' https://api.example/v1",
     "body": body("bearer_in_header", 24),
     "note": ("see the case name")},
    {"id": "gitlab_pat_routable", "family": "gitlab_pat",
     "line": "clone it with " + "gl" + "pat-" + body("gitlab_pat_routable", 27) + ".01." + body("gitlab_pat_routable_crc", 9, _B36) + " if the bot token fails",
     "body": body("gitlab_pat_routable", 27) + ".01." + body("gitlab_pat_routable_crc", 9, _B36),
     "note": ("see the case name")},
    {"id": "gitlab_pat_reference_hint_erased", "family": "gitlab_pat",
     "line": "clone it with " + "gl" + "pat-..." + body("glpat_n10_hint", 4) + " if the bot token fails",
     "body": body("glpat_n10_hint", 4),
     "note": ("see the case name")},
    {"id": "gitlab_pat_reference_hint_routable_erased", "family": "gitlab_pat",
     "line": "clone it with " + "gl" + "pat-..." + body("glpat_n10_rhint", 4) + ".01." + body("glpat_n10_rhint_crc", 9, _B36) + " if the bot token fails",
     "body": body("glpat_n10_rhint", 4) + ".01." + body("glpat_n10_rhint_crc", 9, _B36),
     "note": ("see the case name")},
    {"id": "gitlab_pat_routable_unversioned", "family": "gitlab_pat",
     "line": "the runner token is " + "gl" + "pat-" + body("gitlab_pat_routable_nv", 31) + "." + body("gitlab_pat_routable_nv_crc", 9, _B36) + " (rotated weekly)",
     "body": body("gitlab_pat_routable_nv", 31) + "." + body("gitlab_pat_routable_nv_crc", 9, _B36),
     "note": ("see the case name")},
    {"id": "bearer_lowercase_header", "family": "bearer_bare",
     "line": "curl -H 'author" + "ization: bearer " + body("bearer_lowercase_header", 24) + "' https://api.example/v1",
     "body": body("bearer_lowercase_header", 24),
     "note": ("see the case name")},
    {"id": "bearer_uppercase_scheme", "family": "bearer_bare",
     "line": "Author" + "ization: BEARER " + body("bearer_uppercase_scheme", 24),
     "body": body("bearer_uppercase_scheme", 24),
     "note": "see the case name"},

    {"id": "labelled_value_token_midline", "family": "labelled_value",
     "line": "Use to" + "ken=" + body("lv_token_mid", 24) + " for the api",
     "body": body("lv_token_mid", 24),
     "note": "see the case name"},
    {"id": "labelled_value_pwd", "family": "labelled_value",
     "line": "pw" + "d: " + body("lv_pwd", 16),
     "body": body("lv_pwd", 16),
     "note": "see the case name"},
    {"id": "labelled_value_long", "family": "labelled_value",
     "line": "pass" + "word: " + body("lv_long", 28),
     "body": body("lv_long", 28),
     "note": ("see the case name")},
    {"id": "labelled_value_quoted", "family": "labelled_value",
     "line": "db_pass" + "word = '" + body("lv_quoted", 20) + "' in settings.py",
     "body": body("lv_quoted", 20),
     "note": "see the case name"},
    {"id": "labelled_value_json", "family": "labelled_value",
     "line": '{"user": "svc", "pass' + 'word": "' + body("lv_json", 22) + '"}',
     "body": body("lv_json", 22),
     "note": "see the case name"},
    {"id": "escaped_prefix_token_pct_aws", "family": "escaped_prefix_token",
     "line": "q=keys%0A" + "AK" + "IA" + body("ept_aws", 16, _UPPER),
     "body": body("ept_aws", 16, _UPPER),
     "note": "see the case name"},
    {"id": "escaped_prefix_token_nl_openai", "family": "escaped_prefix_token",
     "line": "the payload was {\"k\":\"x\\n" + "sk-" + "proj-" + body("ept_openai", 24) + "\"}",
     "body": body("ept_openai", 24),
     "note": "see the case name"},
    {"id": "bearer_escaped_newline", "family": "bearer_bare",
     "line": "headers were ok\\n" + "Bea" + "rer " + body("bearer_escaped_nl", 24),
     "body": body("bearer_escaped_nl", 24),
     "note": "see the case name"},




    {"id": "labelled_value_long_upper_name", "family": "labelled_value",
     "line": "export GITHUB_TO" + "KEN_SCOPE_DESCRIPTION_TEXT=" + body("lv_long_upper", 6) + " ok",
     "body": body("lv_long_upper", 6),
     "note": "see the case name"},
    {"id": "labelled_value_long_upper_prefix", "family": "labelled_value",
     "line": "run with SERVICE_ACCOUNT_ROTATION_SCHEDULE_PASS" + "WORD=" + body("lv_long_prefix", 5) + " now",
     "body": body("lv_long_prefix", 5),
     "note": "see the case name"},
    {"id": "labelled_value_glued_bare_author_header", "family": "labelled_value",
     "line": "pw" + "=" + body("lv_author_tail", 16) + "Author:" + body("lv_author_tail2", 16) + " end",
     "body": body("lv_author_tail", 16) + "Author:" + body("lv_author_tail2", 16),
     "note": ("see the case name")},
    {"id": "nkey_seed_sa", "family": "nkey_seed",
     "line": "the account seed is " + "SA" + body("nkey_sa", 56, _B32),
     "body": "SA" + body("nkey_sa", 56, _B32),
     "note": "see the case name"},
    {"id": "nkey_seed_so", "family": "nkey_seed",
     "line": "operator key rotated to " + "SO" + body("nkey_so", 56, _B32),
     "body": "SO" + body("nkey_so", 56, _B32),
     "note": "see the case name"},







    {"id": "nkey_seed_escaped_nl", "family": "nkey_seed",
     "line": "key\\n" + "SU" + body("nkey_esc_nl", 56, _B32),
     "body": "SU" + body("nkey_esc_nl", 56, _B32),
     "note": ("see the case name")},
    {"id": "nkey_seed_escaped_pct", "family": "nkey_seed",
     "line": "q=seed%3D" + "SU" + body("nkey_esc_pct", 56, _B32),
     "body": "SU" + body("nkey_esc_pct", 56, _B32),
     "note": ("see the case name")},





    {"id": "nkey_seed_escaped_u", "family": "nkey_seed",
     "line": "key" + chr(92) + "u003d" + "SU" + body("nkey_esc_u", 56, _B32),
     "body": "SU" + body("nkey_esc_u", 56, _B32),
     "note": ("see the case name")},





    {"id": "url_userinfo_slash_in_password", "family": "url_userinfo",
     "line": "nats://" + "user:" + body("urlpw_slash_a", 8) + "/"
             + body("urlpw_slash_b", 8) + "@nats.example:4222",
     "body": body("urlpw_slash_a", 8) + "/" + body("urlpw_slash_b", 8),
     "note": ("see the case name")},
    {"id": "url_userinfo_at_in_password", "family": "url_userinfo",
     "line": "amqp://" + "svc:" + body("urlpw_at_a", 6) + "@"
             + body("urlpw_at_b", 6) + "@mq.example:5672",
     "body": body("urlpw_at_a", 6) + "@" + body("urlpw_at_b", 6),
     "note": ("see the case name")},
    {"id": "url_userinfo_colon_in_password", "family": "url_userinfo",
     "line": "postgres://" + "app:" + body("urlpw_colon_a", 6) + ":"
             + body("urlpw_colon_b", 6) + "@db.example:5432/app",
     "body": body("urlpw_colon_a", 6) + ":" + body("urlpw_colon_b", 6),
     "note": "see the case name"},
    {"id": "url_userinfo_pct40_in_password", "family": "url_userinfo",
     "line": "redis://" + "cache:" + body("urlpw_pct_a", 6) + "%40"
             + body("urlpw_pct_b", 6) + "@cache.example:6379/0",
     "body": body("urlpw_pct_a", 6) + "%40" + body("urlpw_pct_b", 6),
     "note": ("see the case name")},
    {"id": "url_userinfo_no_username", "family": "url_userinfo",
     "line": "redis://" + ":" + body("urlpw_nouser", 16) + "@cache.example:6379/0",
     "body": body("urlpw_nouser", 16),
     "note": ("see the case name")},







    {"id": "url_userinfo_json_email_delimiters", "family": "url_userinfo",
     "corpus": False,
     "line": '{"dsn":"https://sync:' + body("urlovl_json", 16)
             + '@db.example/db/x","email":"bob@example.com","n":1}',
     "body": body("urlovl_json", 16),
     "unit_expect": '{"dsn":"https://***:***@example.com","n":1}',
     "note": "see the case name"},
    {"id": "url_userinfo_two_urls_one_object", "family": "url_userinfo",
     "corpus": False,
     "line": '{"a":"https://one:' + body("urlovl_two", 12)
             + '@example.com/x","b":"https://two:pw2@example.com/y"}',
     "body": body("urlovl_two", 12),
     "unit_expect": '{"a":"https://***:***@example.com/x",'
                    '"b":"https://***:***@example.com/y"}',
     "note": ("see the case name")},
    {"id": "url_userinfo_path_at_after_colon", "family": "url_userinfo",
     "line": "GET http://api:8080/v1/users/user@example.com/profile HTTP/1.1",
     "body": "8080/v1/users/user",
     "unit_expect": "GET http://***:***@example.com/profile HTTP/1.1",
     "note": ("see the case name")},
    {"id": "url_userinfo_html_anchor_email", "family": "url_userinfo",
     "corpus": False,
     "line": 'link <a href="nats://svc:' + body("urlovl_html", 10)
             + '@mq:4222">x</a> mail bob@example.com',
     "body": body("urlovl_html", 10),
     "unit_expect": 'link <a href="nats://***:***@mq:4222">x</a> '
                    'mail bob@example.com',
     "note": ("see the case name")},










    {"id": "url_userinfo_punct_password_masks", "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urlovl_ap", 6) + "'q@db1/x "
             "mysql://app:" + body("urlovl_ac", 6) + ",q@db2/y "
             "redis://app:" + body("urlovl_as", 6) + ";q@db3/0",
     "body": body("urlovl_ap", 6) + body("urlovl_ac", 6) + body("urlovl_as", 6),
     "unit_expect": "postgres://***:***@db1/x mysql://***:***@db2/y "
                    "redis://***:***@db3/0",
     "note": ("see the case name")},
    {"id": "url_userinfo_angle_close_then_email", "family": "url_userinfo",
     "corpus": False,
     "line": "x <https://u:" + body("urlovl_gt", 8) + "@h1>,bob@example.com",
     "body": body("urlovl_gt", 8),
     "unit_expect": 'x <https://***:***@example.com',
     "note": "see the case name"},
    {"id": "url_userinfo_backtick_close_then_email", "family": "url_userinfo",
     "corpus": False,
     "line": "run `https://u:" + body("urlovl_bt", 8) + "@h1`,bob@example.com",
     "body": body("urlovl_bt", 8),
     "unit_expect": 'run `https://***:***@example.com',
     "note": "see the case name"},
    {"id": "url_userinfo_uppercase_scheme", "family": "url_userinfo",
     "corpus": False,
     "line": "POSTGRES://app:" + body("urlovl_us", 10) + "@db.example/x",
     "body": body("urlovl_us", 10),
     "unit_expect": "POSTGRES://***:***@db.example/x",
     "note": ("see the case name")},
    {"id": "url_userinfo_slash_in_username_no_match", "family": "url_userinfo",
     "corpus": False,
     "line": "https://user/name:pw@host",
     "body": "https://user/name:pw@host",
     "unit_expect": "https://user/name:pw@host",
     "note": ("see the case name")},



    {"id": "url_userinfo_digit_glued_scheme", "family": "url_userinfo",
     "corpus": False,
     "line": "send 1http://app:" + body("urlovl_r13dig", 6) + "@h1 done",
     "body": body("urlovl_r13dig", 6),
     "unit_expect": "send 1http://***:***@h1 done",
     "note": ("see the case name")},
    {"id": "url_userinfo_dots_glued_scheme", "family": "url_userinfo",
     "corpus": False,
     "line": "x=..postgres://app:" + body("urlovl_r13dot", 6) + "@db/x done",
     "body": body("urlovl_r13dot", 6),
     "unit_expect": "x=..postgres://***:***@db/x done",
     "note": "see the case name"},
    {"id": "url_userinfo_pct3d_glued_scheme", "family": "url_userinfo",
     "corpus": False,
     "line": "callback%3Dhttps://app:" + body("urlovl_r13p3d", 6) + "@h/x done",
     "body": body("urlovl_r13p3d", 6),
     "unit_expect": "callback%3Dhttps://***:***@h/x done",
     "note": ("see the case name")},
    {"id": "url_userinfo_dash_glued_scheme", "family": "url_userinfo",
     "corpus": False,
     "line": "-http://app:" + body("urlovl_r13dash", 6) + "@h done",
     "body": body("urlovl_r13dash", 6),
     "unit_expect": "-http://***:***@h done",
     "note": ("see the case name")},
    {"id": "url_userinfo_long_scheme_run_masks", "family": "url_userinfo",
     "corpus": False,
     "line": "a" * 41 + "postgres://app:" + body("urlovl_r13run", 6) + "@db/x",
     "body": body("urlovl_r13run", 6),
     "unit_expect": "a" * 41 + "postgres://***:***@db/x",
     "note": ("see the case name")},
    {"id": "url_userinfo_joiner_comma_masks_both", "family": "url_userinfo",
     "corpus": False,
     "line": ("https://app:" + body("urlovl_r13jc1", 6) + "@h/a, "
              "postgres://app:" + body("urlovl_r13jc2", 6) + "@h2/y"),
     "body": body("urlovl_r13jc1", 6) + body("urlovl_r13jc2", 6),
     "unit_expect": "https://***:***@h/a, postgres://***:***@h2/y",
     "note": ("see the case name")},
    {"id": "url_userinfo_joiner_comma_nospace_masks_both", "family": "url_userinfo",
     "corpus": False,
     "line": ("https://app:" + body("urlovl_r13jn1", 6) + "@h/a,postgres://app:"
              + body("urlovl_r13jn2", 6) + "@h2/y"),
     "body": body("urlovl_r13jn1", 6) + body("urlovl_r13jn2", 6),
     "unit_expect": "https://***:***@h/a,postgres://***:***@h2/y",
     "note": "see the case name"},
    {"id": "url_userinfo_joiner_semicolon_pipe_masks_both", "family": "url_userinfo",
     "corpus": False,
     "line": ("https://app:" + body("urlovl_r13js1", 6) + "@h/a; postgres://app:"
              + body("urlovl_r13js2", 6) + "@h2/y|redis://app:"
              + body("urlovl_r13js3", 6) + "@h3/0"),
     "body": body("urlovl_r13js1", 6) + body("urlovl_r13js2", 6) + body("urlovl_r13js3", 6),
     "unit_expect": ("https://***:***@h/a; postgres://***:***@h2/y"
                     "|redis://***:***@h3/0"),
     "note": "see the case name"},
    {"id": "url_userinfo_joiner_markup_masks_both", "family": "url_userinfo",
     "corpus": False,
     "line": ("<td>https://app:" + body("urlovl_r13jm1", 6)
              + "@h/a</td><td>postgres://app:" + body("urlovl_r13jm2", 6)
              + "@h2/y</td><br>redis://app:" + body("urlovl_r13jm3", 6)
              + "@h3/0&next=mysql://app:" + body("urlovl_r13jm4", 6) + "@h4/z"),
     "body": (body("urlovl_r13jm1", 6) + body("urlovl_r13jm2", 6)
              + body("urlovl_r13jm3", 6) + body("urlovl_r13jm4", 6)),
     "unit_expect": ("<td>https://***:***@h/a</td><td>postgres://***:***@h2/y"
                     "</td><br>redis://***:***@h3/0&next=mysql://***:***@h4/z"),
     "note": "see the case name"},
    {"id": "url_userinfo_space_in_password_no_match", "family": "url_userinfo",
     "corpus": False,
     "line": "https://app:pa ss@h/x",
     "body": "https://app:pa ss@h/x",
     "unit_expect": "https://app:pa ss@h/x",
     "note": ("see the case name")},

    {"id": 'url_userinfo_dquote_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_dquote_a", 6) + '"' + body("urln0_dquote_b", 6) + "@db/x",
     "body": body("urln0_dquote_a", 6) + '"' + body("urln0_dquote_b", 6),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_lt_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_lt_a", 6) + '<' + body("urln0_lt_b", 6) + "@db/x",
     "body": body("urln0_lt_a", 6) + '<' + body("urln0_lt_b", 6),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_gt_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_gt_a", 6) + '>' + body("urln0_gt_b", 6) + "@db/x",
     "body": body("urln0_gt_a", 6) + '>' + body("urln0_gt_b", 6),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_backtick_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_backtick_a", 6) + '`' + body("urln0_backtick_b", 6) + "@db/x",
     "body": body("urln0_backtick_a", 6) + '`' + body("urln0_backtick_b", 6),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_question_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_question_a", 6) + '?' + body("urln0_question_b", 6) + "@db/x",
     "body": body("urln0_question_a", 6) + '?' + body("urln0_question_b", 6),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_hash_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_hash_a", 6) + '#' + body("urln0_hash_b", 6) + "@db/x",
     "body": body("urln0_hash_a", 6) + '#' + body("urln0_hash_b", 6),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_gt_and_at_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_gtat_a", 4) + ">" + body("urln0_gtat_b", 4) + "@" + body("urln0_gtat_c", 4) + "@db:5432/prod",
     "body": body("urln0_gtat_a", 4) + ">" + body("urln0_gtat_b", 4) + "@" + body("urln0_gtat_c", 4),
     "unit_expect": 'postgres://***:***@db:5432/prod',
     "note": "see the case name"},
    {"id": 'url_userinfo_at_then_quote_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "https://app:" + body("urln0_atq_a", 6) + "@\"" + body("urln0_atq_b", 6) + "@db/x",
     "body": body("urln0_atq_a", 6) + "@\"" + body("urln0_atq_b", 6),
     "unit_expect": 'https://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_compact_json_keeps_boundaries', "family": "url_userinfo",
     "corpus": False,
     "line": '{"dsn":"https://sync:' + body("urln0_json", 12) + '@db.example/db/x","email":"bob@example.com","n":1}',
     "body": body("urln0_json", 12),
     "unit_expect": '{"dsn":"https://***:***@example.com","n":1}',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_json_array_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_json_array_a", 6) + "@db1" + '","' + "postgres://u2:" + body("urln1_json_array_b", 6) + "@db2",
     "body": body("urln1_json_array_a", 6) + body("urln1_json_array_b", 6),
     "unit_expect": 'postgres://***:***@db1","postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_comma_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_comma_a", 6) + "@db1" + ',' + "postgres://u2:" + body("urln1_comma_b", 6) + "@db2",
     "body": body("urln1_comma_a", 6) + body("urln1_comma_b", 6),
     "unit_expect": 'postgres://***:***@db1,postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_semicolon_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_semicolon_a", 6) + "@db1" + ';' + "postgres://u2:" + body("urln1_semicolon_b", 6) + "@db2",
     "body": body("urln1_semicolon_a", 6) + body("urln1_semicolon_b", 6),
     "unit_expect": 'postgres://***:***@db1;postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_pipe_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_pipe_a", 6) + "@db1" + '|' + "postgres://u2:" + body("urln1_pipe_b", 6) + "@db2",
     "body": body("urln1_pipe_a", 6) + body("urln1_pipe_b", 6),
     "unit_expect": 'postgres://***:***@db1|postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_br_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_br_a", 6) + "@db1" + '<br>' + "postgres://u2:" + body("urln1_br_b", 6) + "@db2",
     "body": body("urln1_br_a", 6) + body("urln1_br_b", 6),
     "unit_expect": 'postgres://***:***@db1<br>postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_amp_next_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_amp_next_a", 6) + "@db1" + '&next=' + "postgres://u2:" + body("urln1_amp_next_b", 6) + "@db2",
     "body": body("urln1_amp_next_a", 6) + body("urln1_amp_next_b", 6),
     "unit_expect": 'postgres://***:***@db1&next=postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_sq_comma_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_sq_comma_a", 6) + "@db1" + "','" + "postgres://u2:" + body("urln1_sq_comma_b", 6) + "@db2",
     "body": body("urln1_sq_comma_a", 6) + body("urln1_sq_comma_b", 6),
     "unit_expect": "postgres://***:***@db1','postgres://***:***@db2",
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_paren_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_paren_a", 6) + "@db1" + '),(' + "postgres://u2:" + body("urln1_paren_b", 6) + "@db2",
     "body": body("urln1_paren_a", 6) + body("urln1_paren_b", 6),
     "unit_expect": 'postgres://***:***@db1),(postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_pct0a_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_pct0a_a", 6) + "@db1" + '%0A' + "postgres://u2:" + body("urln1_pct0a_b", 6) + "@db2",
     "body": body("urln1_pct0a_a", 6) + body("urln1_pct0a_b", 6),
     "unit_expect": 'postgres://***:***@db1%0Apostgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_port_comma_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_port_comma_a", 6) + "@db1" + ':8080,' + "postgres://u2:" + body("urln1_port_comma_b", 6) + "@db2",
     "body": body("urln1_port_comma_a", 6) + body("urln1_port_comma_b", 6),
     "unit_expect": 'postgres://***:***@db1:8080,postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_host_stops_at_comma', "family": "url_userinfo",
     "corpus": False,
     "line": "https://app:" + body("urlovl_r13hc", 6) + "@h,xhttp://u2:p2@h2/y",
     "body": body("urlovl_r13hc", 6),
     "unit_expect": 'https://***:***@h,xhttp://***:***@h2/y',
     "note": "see the case name"},
    {"id": 'url_userinfo_mongo_multihost_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "mongodb://app:" + body("urln1_mongo", 8) + "@h1:27017,h2:27017/db",
     "body": body("urln1_mongo", 8),
     "unit_expect": 'mongodb://***:***@h1:27017,h2:27017/db',
     "note": "see the case name"},
    {"id": 'url_userinfo_quote_and_question_in_password_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urln0_qq_a", 5) + '"' + body("urln0_qq_b", 5) + "?" + body("urln0_qq_c", 5) + "@db/x",
     "body": body("urln0_qq_a", 5) + '"' + body("urln0_qq_b", 5) + "?" + body("urln0_qq_c", 5),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_question_in_username_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "https://us?er:" + body("urln0_uq", 8) + "@h/x",
     "body": body("urln0_uq", 8),
     "unit_expect": 'https://***:***@h/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_empty_host_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_empty", 8) + "@,x",
     "body": body("urln1_empty", 8),
     "unit_expect": 'postgres://***:***@,x',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_close_paren_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_cp_a", 6) + "@db1)postgres://u2:" + body("urln1_cp_b", 6) + "@db2",
     "body": body("urln1_cp_a", 6) + body("urln1_cp_b", 6),
     "unit_expect": 'postgres://***:***@db1)postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_dquote_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_dquote_a", 6) + "@db1" + '"' + "postgres://u2:" + body("urln1_dquote_b", 6) + "@db2",
     "body": body("urln1_dquote_a", 6) + body("urln1_dquote_b", 6),
     "unit_expect": 'postgres://***:***@db1"postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_squote_no_path_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_squote_a", 6) + "@db1" + "'" + "postgres://u2:" + body("urln1_squote_b", 6) + "@db2",
     "body": body("urln1_squote_a", 6) + body("urln1_squote_b", 6),
     "unit_expect": "postgres://***:***@db1'postgres://***:***@db2",
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_lt_glued_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_glt_a", 6) + "@db1" + '<' + "postgres://u2:" + body("urln1_glt_b", 6) + "@db2",
     "body": body("urln1_glt_a", 6) + body("urln1_glt_b", 6),
     "unit_expect": 'postgres://***:***@db1<postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_gt_glued_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_ggt_a", 6) + "@db1" + '>' + "postgres://u2:" + body("urln1_ggt_b", 6) + "@db2",
     "body": body("urln1_ggt_a", 6) + body("urln1_ggt_b", 6),
     "unit_expect": 'postgres://***:***@db1>postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_open_paren_glued_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_gopen_paren_a", 6) + "@db1" + '(' + "postgres://u2:" + body("urln1_gopen_paren_b", 6) + "@db2",
     "body": body("urln1_gopen_paren_a", 6) + body("urln1_gopen_paren_b", 6),
     "unit_expect": 'postgres://***:***@db1(postgres://***:***@db2',
     "note": "see the case name"},
    {"id": 'url_userinfo_joiner_backtick_glued_masks_both', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_gbacktick_a", 6) + "@db1" + '`' + "postgres://u2:" + body("urln1_gbacktick_b", 6) + "@db2",
     "body": body("urln1_gbacktick_a", 6) + body("urln1_gbacktick_b", 6),
     "unit_expect": 'postgres://***:***@db1`postgres://***:***@db2',
     "note": "see the case name"},
    {"id": "url_userinfo_joiner_backslash_glued_masks_both", "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:" + body("urln1_gbs_a", 6) + "@db1" + "\\" + "postgres://u2:" + body("urln1_gbs_b", 6) + "@db2",
     "body": body("urln1_gbs_a", 6) + body("urln1_gbs_b", 6),
     "unit_expect": 'postgres://***:***@db1\\postgres://***:***@db2',
     "note": "see the case name"},

    {"id": 'url_userinfo_review_f1_mysql_paren_host', "family": "url_userinfo",
     "corpus": False,
     "line": "mysql://app:" + body("urlf1_my_a", 4) + "@" + body("urlf1_my_b", 8) + "@(db:3306)/x",
     "body": body("urlf1_my_a", 4) + body("urlf1_my_b", 8),
     "unit_expect": 'mysql://***:***@(db:3306)/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f1_libpq_socket_host', "family": "url_userinfo",
     "corpus": False,
     "line": "postgresql://app:" + body("urlf1_pq_a", 4) + "@" + body("urlf1_pq_b", 8) + "@%2Fvar%2Frun%2Fpostgresql/db",
     "body": body("urlf1_pq_a", 4) + body("urlf1_pq_b", 8),
     "unit_expect": 'postgresql://***:***@%2Fvar%2Frun%2Fpostgresql/db',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f1_quoted_empty_host', "family": "url_userinfo",
     "corpus": False,
     "line": "'redis://:" + body("urlf1_rq_a", 4) + "@" + body("urlf1_rq_b", 8) + "@'",
     "body": body("urlf1_rq_a", 4) + body("urlf1_rq_b", 8),
     "unit_expect": "'redis://***:***@'",
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f1_at_only_password', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://u:@@,",
     "body": "@@",
     "unit_expect": 'postgres://***:***@,',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f2_plus_glued', "family": "url_userinfo",
     "corpus": False,
     "line": "https://u:p#q@h+postgres://u2:" + body("urlf2_plus", 8) + "@db/x",
     "body": body("urlf2_plus", 8),
     "unit_expect": 'https://***:***@h+postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f2_colon_glued', "family": "url_userinfo",
     "corpus": False,
     "line": "https://u:p#q@h:postgres://u2:" + body("urlf2_colon", 8) + "@db/x",
     "body": body("urlf2_colon", 8),
     "unit_expect": 'https://***:***@h:postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f2_bracket_glued', "family": "url_userinfo",
     "corpus": False,
     "line": "[https://u:p#q@h][postgres://u2:" + body("urlf2_brk", 8) + "@db/x]",
     "body": body("urlf2_brk", 8),
     "unit_expect": '[https://***:***@h][postgres://***:***@db/x]',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f2_brace_glued', "family": "url_userinfo",
     "corpus": False,
     "line": "{https://u:p\"q@h}{postgres://u2:" + body("urlf2_brace", 8) + "@db/x}",
     "body": body("urlf2_brace", 8),
     "unit_expect": '{https://***:***@h}{postgres://***:***@db/x}',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f2_equals_glued', "family": "url_userinfo",
     "corpus": False,
     "line": "https://:p@h=postgres://u2:" + body("urlf2_eq", 8) + "@db/x",
     "body": body("urlf2_eq", 8),
     "unit_expect": 'https://***:***@h=postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_review_f2_dot_glued', "family": "url_userinfo",
     "corpus": False,
     "line": "https://u:p" + "@h.postgres://u2:" + body("urlf2_dot", 8) + "@db/x",
     "body": body("urlf2_dot", 8),
     "unit_expect": 'https://***:***@h.postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_user_300_chars_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "https://" + "u" * 300 + ":" + body("urlf6_user", 8) + "@h/x",
     "body": body("urlf6_user", 8),
     "unit_expect": 'https://***:***@h/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_guard_window_long_glued_scheme', "family": "url_userinfo",
     "corpus": False,
     "line": "https://u:p@h+" + "x" * 30 + "://u2:" + body("urlg_win", 8) + "@db/x",
     "body": body("urlg_win", 8),
     "unit_expect": 'https://***:***@h+xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_dotted_username_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://first.last:" + body("urlg_dot", 8) + "@db/x",
     "body": body("urlg_dot", 8),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_password_300_chars_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "postgres://app:" + body("urlg_pw300", 300) + "@db/x",
     "body": body("urlg_pw300", 300),
     "unit_expect": 'postgres://***:***@db/x',
     "note": "see the case name"},
    {"id": 'url_userinfo_scheme_40_chars_masks', "family": "url_userinfo",
     "corpus": False,
     "line": "x " + "s" * 40 + "://app:" + body("urlg_sc40", 8) + "@db/x",
     "body": body("urlg_sc40", 8),
     "unit_expect": 'x ssssssssssssssssssssssssssssssssssssssss://***:***@db/x',
     "note": "see the case name"},
    {"id": "url_userinfo_guard_window_40_char_glued_scheme", "family": "url_userinfo",
     "corpus": False,
     "line": "https://u:p@h+" + "a" * 40 + "://u2:" + body("urlg_win40", 8) + "@db/x",
     "body": body("urlg_win40", 8),
     "unit_expect": 'https://***:***@h+aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa://***:***@db/x',
     "note": "see the case name"},
    {"id": "url_userinfo_at_in_username_no_match", "family": "url_userinfo",
     "corpus": False,
     "line": "https://user@x:app@host",
     "body": "https://user@x:app@host",
     "unit_expect": "https://user@x:app@host",
     "note": ("see the case name")},
    {"id": "url_userinfo_scheme_11_chars_masks", "family": "url_userinfo",
     "corpus": False,
     "line": "nebulaxmesh://app:" + body("urlovl_r13sc", 6) + "@mesh.example:7474/x",
     "body": body("urlovl_r13sc", 6),
     "unit_expect": "nebulaxmesh://***:***@mesh.example:7474/x",
     "note": ("see the case name")},
    {"id": "url_userinfo_plus_srv_scheme_restart", "family": "url_userinfo",
     "corpus": False,
     "line": "mongodb+srv://app:" + body("urlovl_r13srv", 6) + "@h/admin",
     "body": body("urlovl_r13srv", 6),
     "unit_expect": "mongodb+srv://***:***@h/admin",
     "note": ("see the case name")},
    {"id": "url_userinfo_plus_glued_scheme", "family": "url_userinfo",
     "corpus": False,
     "line": "+http://app:" + body("urlovl_r13plus", 6) + "@h done",
     "body": body("urlovl_r13plus", 6),
     "unit_expect": "+http://***:***@h done",
     "note": "see the case name"},
    {"id": "url_userinfo_long_glued_scheme_masks", "family": "url_userinfo",
     "corpus": False,
     "line": "a" * 41 + "http" + ":" + "//user:" + body("urlovl_n8glued", 8) + "@h/x",
     "body": body("urlovl_n8glued", 8),
     "unit_expect": "a" * 41 + "http" + "://***:***@h/x",
     "note": ("see the case name")},
    {"id": "url_userinfo_bearer_glued_long_token_masks", "family": "url_userinfo",
     "corpus": False,
     "line": "Bearer " + "a" * 60 + "://u:" + body("urlovl_n8bearer", 8) + "@h/x",
     "body": body("urlovl_n8bearer", 8),
     "unit_expect": "Bearer " + "a" * 60 + "://***:***@h/x",
     "note": ("see the case name")},
    {"id": "url_userinfo_service_token_glued_long_masks", "family": "url_userinfo",
     "corpus": False,
     "line": "s." + "a" * 60 + "://u:" + body("urlovl_n8svc", 8) + "@h/x",
     "body": body("urlovl_n8svc", 8),
     "unit_expect": "s." + "a" * 60 + "://***:***@h/x",
     "note": "see the case name"},
    {"id": "url_userinfo_compact_quote_collapse_text", "family": "url_userinfo",
     "corpus": False,
     "line": "'https://user:" + "pass@host/x','user@example.com'",
     "body": "'https://user:" + "pass@host/x','user@example.com'",
     "unit_expect": "'https://***:***@example.com'",
     "note": ("see the case name")},
    {"id": "url_userinfo_compact_kv_fake_userinfo_text", "family": "url_userinfo",
     "corpus": False,
     "line": "url=https://host" + ":8080/a,email=user@example.com",
     "body": "url=https://host" + ":8080/a,email=user@example.com",
     "unit_expect": "url=https://***:***@example.com",
     "note": "see the case name"},
    {"id": "url_userinfo_schemeless_neighbour_last_at", "family": "url_userinfo",
     "corpus": False,

     "line": "postgres://u" + ":p@host,a:p@ssword@localhost/p",
     "body": "postgres://u" + ":p@host,a:p@ssword@localhost/p",
     "unit_expect": "postgres://***:***@localhost/p",
     "note": ("see the case name")},
    {"id": "prose_token_word", "family": "prose_must_survive",
     "line": "the token is rotated weekly", "body": "the token is rotated weekly",
     "note": "see the case name"},
    {"id": "prose_short_assignment", "family": "prose_must_survive",
     "line": "token=abc123", "body": "token=abc123",
     "note": "see the case name"},
    {"id": "prose_label_empty", "family": "prose_must_survive",
     "line": "password: ", "body": "password: ",
     "note": "see the case name"},
]



















KNOWN_OVERMASKS = [
    {"id": "placeholder_after_label",
     "family": "label_assignment",

     "line": "password: " + "<" + "red" + "acted" + ">",






     "masked": "password: " + "*" * 3,
     "reference_masks": True,
     "fleet_changes": False},









    {"id": "compact_quote_run_collapses",
     "family": "url_userinfo",
     "line": "'https://user:" + "pass@host/x','user@example.com'",
     "masked": "'https://***:***@host/x','user@example.com'",
     "reference_masks": True,
     "fleet_changes": True},
    {"id": "compact_kv_fakes_userinfo",
     "family": "url_userinfo",
     "line": "url=https://host" + ":8080/a,email=user@example.com",



     "masked": "url=https://host" + ":8080/a,email=user@example.com",
     "reference_masks": False,
     "fleet_changes": True},
]


def fixture_input(entry_id: str) -> str | None:
    ""
    if entry_id in FAMILIES:
        spec = FAMILIES[entry_id]
        return fixture_line(entry_id)
    for v in VARIANTS:
        if v["id"] == entry_id:
            return v["line"]
    return None





REQUIRED_FAMILIES = tuple(sorted(FAMILIES))









































FLEET_ORDER = (
    "pem_private_key",
    "url_userinfo",
    "labelled_value",
    "vault_kv_token",
    "vault_service_token",
    "nkey_seed",
    "gitlab_pat",
    "escaped_prefix_token",
    "bearer_bare",
    "authorization_basic",
    "app_password_labelled",
    "email",
)


COVERAGE_STATES = ("scrubbed", "known-gap", "passthrough")

ORIGIN_STATES = ("fleet", "hermes", "spec")

























REQUIRED_BY_STATES = ("reference", "fleet", "both", "gap", "neither")


LEAK_WINDOW = 8























MIN_COUNTED_WINDOW = 4


def fleet_families() -> tuple[str, ...]:
    ""
    return tuple(
        fam
        for fam, spec in FAMILIES.items()
        if spec["origin"] in ("fleet", "spec") and spec["coverage"] == "scrubbed"
    )


def spec_problems() -> list[str]:
    ""
    problems: list[str] = []
    derived = set(fleet_families())
    declared = set(FLEET_ORDER)
    for missing in sorted(derived - declared):
        problems.append(f"{missing}: implemented by fleet_apply but missing from FLEET_ORDER")
    for extra in sorted(declared - derived):
        problems.append(f"FLEET_ORDER lists {extra}, which the fleet layer does not implement")
    for fam, spec in FAMILIES.items():
        if spec["coverage"] == "known-gap" and not spec.get("note"):
            problems.append(f"{fam}: a known-gap with no note saying why")
        cls = spec.get("reference_mask")
        rrm = spec.get("reference_reveal_max", 0)
        if cls == "elision" and not 1 <= rrm <= 10:
            problems.append(f"{fam}: reference class is elision but reference_reveal_max={rrm} "
                            "is outside 1..10 (the scrubber's observed head/tail caps summed)")
        if cls != "elision" and rrm:
            problems.append(f"{fam}: reference_reveal_max={rrm} on a non-elision reference "
                            "class - a literal/template/blind reference keeps no body chars")
        if spec["coverage"] == "scrubbed" and spec["reveal_max"] > 0 and cls != "elision":
            problems.append(f"{fam}: ships an elision (reveal_max={spec['reveal_max']} > 0) "
                            "but declares no reference elision class; the shipped hint comes "
                            "from the reference layer, so the classes must agree")
        owns_it = spec["origin"] in ("fleet", "spec")
        if spec["coverage"] == "scrubbed" and owns_it and emit_kind(fam) is None:



            problems.append(f"{fam}: the fleet layer owns this rule but has no emit kind")
    return problems


def fleet_apply(text: str) -> str:
    ""
    for family in FLEET_ORDER:
        spec = FAMILIES[family]



        if spec["coverage"] != "scrubbed" or spec["origin"] not in ("fleet", "spec"):
            continue
        if FAMILIES[family]["mask"] is None:
            raise ValueError(
                f"{family}: origin says the fleet layer owns this rule, but mask is "
                "None. A fleet-owned family must declare its emit shape; derived masks "
                "are only for rules the reference supplies.")
        kind = emit_kind(family)
        if kind == "partial":
            raise ValueError(f"{family}: the fleet layer never emits a hint")
        if kind == "pem":





            text = re.sub(spec["pattern"], MASK_PEM_TEXT, text)
        elif kind == "template":
            text = re.sub(spec["pattern"], spec["replace"], text)
        elif kind == "stars":
            text = re.sub(spec["pattern"], "***", text)
        else:
            raise ValueError(f"{family}: no emit shape to apply")
    return text


def emit_kind(family: str) -> str | None:
    ""
    mask = FAMILIES[family]["mask"]
    if mask is None:
        return None
    if mask == MASK_PEM:
        return "pem"
    if mask == MASK_PARTIAL:
        return "partial"
    if mask == MASK_STARS:
        return "template" if "replace" in FAMILIES[family] else "stars"
    raise ValueError(f"{family}: mask {mask!r} is not a known emit shape")













































REFERENCE_LEAK_MIDS: dict[str, str] = {
    "url_userinfo_at_in_password": (
        "amqp://" + "***:***@" + body("urlpw_at_b", 6) + "@mq.example:5672"),



    "gitlab_pat_routable": (
        "gl" + "pat-..." + body("gitlab_pat_routable", 27)[-4:] + ".01."
        + body("gitlab_pat_routable_crc", 9, _B36)),
    "gitlab_pat_routable_unversioned": (
        "gl" + "pat-..." + body("gitlab_pat_routable_nv", 31)[-4:] + "."
        + body("gitlab_pat_routable_nv_crc", 9, _B36)),
}

REFERENCE_MASKS: dict[str, dict] = {
    "app_password_labelled": {"class": "elision", "reference_reveal_max": 4},
    "authorization_basic": {"class": "elision", "reference_reveal_max": 10},
    "authorization_bearer": {"class": "elision", "reference_reveal_max": 10},
    "aws_access_key": {"class": "elision", "reference_reveal_max": 6},
    "bearer_bare": {"class": "elision", "reference_reveal_max": 10,












                    "blind_lines": ("bearer_bare", "bearer_escaped_newline")},
    "github_pat": {"class": "elision", "reference_reveal_max": 6},
    "gitlab_pat": {"class": "elision", "reference_reveal_max": 4,




                   "blind_lines": ("gitlab_pat_reference_hint_erased",
                                   "gitlab_pat_reference_hint_routable_erased",)},
    "jwt": {"class": "elision", "reference_reveal_max": 10},
    "openai_key": {"class": "elision", "reference_reveal_max": 4},
    "label_assignment": {"class": "literal-stars", "reference_reveal_max": 0},
    "pem_private_key": {"class": "literal-pem", "reference_reveal_max": 0},
    "url_userinfo": {"class": "template", "reference_reveal_max": 0,












                     "blind_lines": ("url_userinfo_slash_in_password",
                                     "url_userinfo_path_at_after_colon",)},
}
for _fam, _spec in FAMILIES.items():
    _spec["reference_mask"] = REFERENCE_MASKS.get(_fam, {}).get("class")
    _spec["reference_reveal_max"] = REFERENCE_MASKS.get(_fam, {}).get("reference_reveal_max", 0)



    _blind = REFERENCE_MASKS.get(_fam, {}).get("blind_lines", ())
    _spec["reference_blind_lines"] = tuple(_blind)

MASK_MARK = "..."
ELISION_HEAD_CAP = 6
ELISION_TAIL_CAP = 4


def elision_alternatives(secret: str, body: str, budget: int) -> dict[str, int]:
    ""
    lead = body_lead(secret, body)
    alts: dict[str, int] = {}
    for k in range(lead + ELISION_HEAD_CAP + 1):
        kept_h = max(0, k - lead)
        if kept_h > budget:
            break
        for t in range(min(budget - kept_h, ELISION_TAIL_CAP) + 1):
            repl = secret[:k] + MASK_MARK + (body[len(body) - t:] if t else "")
            alts.setdefault(repl, kept_h + t)
    return alts


def elision_pattern(secret: str, body: str, budget: int) -> re.Pattern:
    ""
    alts = elision_alternatives(secret, body, budget)
    return re.compile("(?:" + "|".join(re.escape(a) for a in alts) + ")")


def elision_kept(secret: str, body: str, mid: str, budget: int):
    ""
    alts = elision_alternatives(secret, body, budget)
    if mid in alts:
        return True, alts[mid]
    widest = elision_alternatives(secret, body, ELISION_HEAD_CAP + ELISION_TAIL_CAP)
    if mid in widest:
        return False, widest[mid]
    return False, None


def splice_mid(text: str, inp: str, secret: str) -> str | None:
    ""
    if not secret or text == inp or inp.count(secret) != 1:
        return None
    i = inp.find(secret)
    tail = inp[i + len(secret):]
    if not text.startswith(inp[:i]):
        return None
    if tail and not text.endswith(tail):
        return None
    if len(text) < i + len(tail):
        return None
    return text[i:len(text) - len(tail)] if tail else text[i:]


def body_lead(secret: str, body: str) -> int:
    ""
    at = secret.find(body)
    return at if at >= 0 else len(secret)


def literal_prefix_ok(mid: str, secret: str, lead: int) -> bool:
    ""
    if not mid or mid == secret:
        return False
    m = re.search(r"\*{3,}$", mid)
    if not m:
        return False
    head = mid[:m.start()]
    return len(head) <= lead and secret.startswith(head)


def emit_render(family: str, secret: str) -> str | None:
    ""
    kind = emit_kind(family)
    if kind is None:
        return None
    if kind == "pem":
        return MASK_PEM_TEXT
    if kind == "template":
        return re.sub(FAMILIES[family]["pattern"], FAMILIES[family]["replace"], secret)
    if kind == "stars":
        return "***"
    raise ValueError(f"{family}: the fleet layer never emits {kind}")


def output_replacement_ok(family: str, secret: str, body: str, mid: str):
    ""
    render = emit_render(family, secret)
    if render is not None and mid == render:
        return True, "fleet emit"
    if literal_prefix_ok(mid, secret, body_lead(secret, body)):
        return True, "literal erase behind preserved label"
    ok, kept = elision_kept(secret, body, mid, FAMILIES[family]["reveal_max"])
    if ok:
        return True, f"elision keeping {kept}"
    if mid == secret:
        return False, "ships the whole secret span unmasked"
    if kept is not None:
        return False, (f"elision keeps {kept} body characters, over the shipped "
                       f"budget reveal_max={FAMILIES[family]['reveal_max']}")
    return False, "not a fleet emit, a label-prefixed erase, or a within-budget elision"


def reference_replacement_ok(family: str, secret: str, body: str, mid: str,
                             entry_id: str | None = None):
    ""
    spec = FAMILIES[family]
    cls = spec["reference_mask"]
    lead = body_lead(secret, body)
    if cls == "elision":
        ok, kept = elision_kept(secret, body, mid, spec["reference_reveal_max"])
        if ok:
            return True, f"reference elision keeping {kept}"


        pinned = REFERENCE_LEAK_MIDS.get(entry_id or "")
        if pinned is not None and mid == pinned:
            return True, ("measured reference leak, pinned in redact_rule."
                          "REFERENCE_LEAK_MIDS (the fleet layer covers it)")
        if kept is not None:
            return False, (f"elision keeps {kept} body characters, over "
                           f"reference_reveal_max={spec['reference_reveal_max']}")
        return False, "not a body-aligned elision"
    if cls == "literal-stars":
        if literal_prefix_ok(mid, secret, lead):
            return True, "literal erase behind preserved label"
        return False, "not a label-prefixed stars erase"
    if cls == "literal-pem":
        if mid == MASK_PEM_TEXT:
            return True, "pem marker"
        return False, f"not the exact pem marker {MASK_PEM_TEXT!r}"
    if cls == "template":
        if mid == emit_render(family, secret):
            return True, "declared template render"




        pinned = REFERENCE_LEAK_MIDS.get(entry_id or "")
        if pinned is not None and mid == pinned:
            return True, ("measured reference leak, pinned in redact_rule."
                          "REFERENCE_LEAK_MIDS (the fleet layer covers it)")
        return False, "not the family's template render"
    return False, ("the reference layer is blind to this family: its one-layer "
                   "output must be the input byte for byte")


def token(family: str) -> str:
    ""
    prefix, filler, suffix = FAMILIES[family]["build"]
    return f"{prefix}{filler}{suffix}"


def secret_body(family: str) -> str:
    ""
    spec = FAMILIES[family]
    declared = spec["build"][1]
    if declared:
        return declared
    if spec["coverage"] == "passthrough":
        return spec["build"][0]
    span = spec.get("body_span")
    if span:




        m = re.search(span, fixture_line(family))
        if not m:
            raise ValueError(f"{family}: body_span does not match its own fixture line")
        return m.group(0)
    raise ValueError(
        f"{family}: no reveal span. Give build a middle element (the random material) "
        f"or declare body_span. An empty span makes every leak check vacuously pass.")














LINE_TEMPLATES = {
    "gitlab_pat": "clone it with {v} if the bot token fails",
    "github_pat": "the mirror bot uses {v}",
    "openai_key": "summarise the incident with {v} as the key",
    "aws_access_key": "the bucket key id is {v}",
    "jwt": "the session jwt was {v}",
    "authorization_bearer": "{v}",
    "authorization_basic": "{v}",
    "pem_private_key": "{v}",
    "url_userinfo": "{v}",
    "label_assignment": "{v}",
    "app_password_labelled": "{v}",
    "bearer_bare": "the api console shows {v}",
    "vault_kv_token": "vault read secret/ssh with {v}",
    "vault_service_token": "the runner uses {v} against vault",
    "nkey_seed": "the operator seed is {v}",
    "email": "made by {v} in last night's run",
    "authentik_app_password": "the service account app password is {v}",
    "prose_must_survive": "{v}",
    "labelled_value": "note {v} end",
    "escaped_prefix_token": "the log line was ok\\n{v}",
}


def fixture_line(family: str) -> str:
    ""
    template = LINE_TEMPLATES.get(family, "token {v} end")
    return template.replace("{v}", token(family))


def secret_in(family: str, text: str) -> str | None:
    ""
    m = re.search(FAMILIES[family]["pattern"], text)
    return m.group(0) if m else None


def longest_surviving_window(text: str, body_text: str) -> int:
    ""
    best = 0
    n = len(body_text)
    for start in range(n):
        for end in range(start + 1, n + 1):
            if body_text[start:end] in text:
                best = max(best, end - start)
            else:
                break
    return best


def maximal_windows(text: str, body_text: str, minimum: int = MIN_COUNTED_WINDOW) -> list[str]:
    ""
    out: list[str] = []
    n = len(body_text)
    start = 0
    while start < n:
        end = start
        while end + 1 <= n and body_text[start:end + 1] in text:
            end += 1
        if end - start >= minimum:
            out.append(body_text[start:end])
            start = end
        else:
            start += 1
    return out


def revealed_chars(line_in: str, line_out: str, secret: str) -> int:
    ""
    if not secret:
        return 0
    at = line_in.find(secret)
    if at < 0:


        return len(secret)
    span_at, span_end = at, at + len(secret)
    sm = difflib.SequenceMatcher(a=line_in, b=line_out, autojunk=False)
    total = 0
    for tag, i1, i2, _j1, _j2 in sm.get_opcodes():
        if tag != "equal":
            continue


        lo, hi = max(i1, span_at), min(i2, span_end)
        if hi > lo:
            total += hi - lo
    return total


def derive_required_by(expected: str, ref_only: str | None, fleet_only: str,
                       coverage: str) -> str:
    ""
    if coverage == "passthrough":
        return "neither"
    if coverage == "known-gap":
        return "gap"
    ref_ok = ref_only == expected
    fleet_ok = fleet_only == expected
    if ref_ok and fleet_ok:
        return "both"
    if ref_ok:
        return "reference"
    if fleet_ok:
        return "fleet"




    raise ValueError(
        "required_by cannot be derived: no single recorded layer output produces "
        "the expected output (the 'union' fallback tag was removed; "
        "an entry that genuinely needs both layers arrives with a ruling, an "
        "entry, and a test - not a re-tag)")







def _boundary_selfcheck() -> None:
    pat = re.compile(FAMILIES["nkey_seed"]["pattern"])
    seed = "SU" + body("boundary_selfcheck", 56, _B32)




    for ctx in ("key\\n", "q=seed%3D", "x%2c", "v\\t", "w\\r",
                "key" + chr(92) + "u003d"):
        if pat.search(ctx + seed) is None:
            raise AssertionError(
                f"nkey left boundary misses a seed after {ctx!r} - this is the "
                "leak shape; restore the escape admit branches of the "
                "alternation, do not edit this case")

    if pat.search("X" + seed) is not None:
        raise AssertionError("nkey left boundary admits a seed glued to an alnum")




    if pat.search("k" + chr(92) + "U003D" + seed) is not None:
        raise AssertionError(
            "nkey left boundary admitted a seed after an UPPERCASE escape - the "
            "case scope of the pattern is gone")

    scrubbed = fleet_apply("q=seed%3D" + seed)
    if seed in scrubbed:
        raise AssertionError(
            "fleet_apply let a percent-glued seed through whole - the value "
            "rule is blind to the exact shape the corpus says is scrubbed")


_boundary_selfcheck()
