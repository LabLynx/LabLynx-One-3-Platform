# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Shared rules for LabLynx.One 3's release images (#114 R48, R49, R53). Standard library only; no path is built in.

The same file is kept in LabLynx-One-3-Products (build/tools/release/) and LabLynx-One-3-Platform (tools/release/), so
each repository builds and checks its images with its own copy (#114 R49 (2)).

AN IMAGE'S LIST lives in the boundary file of the repository that builds it, under "images" (#114 R5, R48 (1)):

  "images": {
    "<part>": {
      "record":     "oap" | "stack" | "license"      whose release record the image belongs to (R48 (3))
      "dockerfile": "build/<part>/Dockerfile"        must also be in "files"
      "bases":      ["python-platform", ...]         keys of build/base-images.json; every FROM names one, by digest
      "files":      ["exact/path", ...]              EVERY repository file the build context holds: no wildcard
      "copies":     [{"from": "oap/", "to": "/opt/lablynx/oap/oap/"}, ...]
                                                     each COPY of the Dockerfile, the same sources, in order
      "made":       ["/opt/lablynx/venvs/oap/", ...] paths the build's own steps make (a virtual environment, a folder)
      "owned":      ["/etc/nginx/"]                  extra places where only listed or made files may be
      "lock":       "requirements.txt"               optional: a made Python environment holds only these packages
      "strip_holds": true                            optional (OAP only): held work is taken out while staging
      "inputs":     ["build/host/runner-digests.json"]
                                                     listed files a release build replaces with a recorded input (R48 (1),
                                                     R49): a release must supply each, and the manifest records its hash
    }
  }

A release image's build context is never the repository: image_context.py stages exactly the listed files, from the
commit, into an empty folder, and the image is built from that folder alone. layer_check.py checks that folder and,
once an image exists, every layer of it."""
import base64, hashlib, json, os, re

IMAGE_KEYS = {"record", "dockerfile", "bases", "files", "copies", "made", "owned", "lock", "strip_holds", "inputs", "why",
              "known_base_keys"}
KNOWN_KEY_FIELDS = {"path", "sha256", "why", "removed"}
RECORDS = ("oap", "stack", "license")

# Where only listed or made files may be, in any image (a whiteout for a listed file is fine).
OWNED_ROOTS = ("/opt/lablynx/", "/srv/", "/usr/local/lib/lablynx", "/usr/local/bin/lablynx", "/etc/lablynxone/",
               "/tmp/", "/root/", "/home/", "/var/lib/oap", "/var/lib/lablynx")

# Never in a source list, a build context or any layer of a release image (R48 (3), (4); R8; #114 map-A section 4).
FORBIDDEN_PATHS = [
    (r"(^|/)one_package_migrate\.py$", "a 2.x migration tool"),
    (r"(^|/)client_migration_stores\.py$", "a 2.x migration tool"),
    (r"(^|/)migration-stores(/|$)", "the 2.x migration stores"),
    (r"(^|/)migration-2x(/|$)", "a 2.x migration file"),
    (r"(^|/)labdrive_store\.py$", "a 2.x migration store"),
    (r"(^|/)oap/sync(/|$)", "the 2.x sync"),
    (r"notebookread_elab", "a 2.x reader"),
    (r"(^|/)eln-lablynx-one-sync\.py$", "2.x's refresh tool"),
    (r"(^|/)deploy-repo(/|$)", "2.x's deployment copy"),
    (r"(^|/)(pymysql|MySQLdb)(/|$)", "a 2.x database driver"),
    (r"(^|/)PyMySQL-[^/]*\.dist-info(/|$)", "a 2.x database driver"),
    (r"(^|/)one-classic\.", "a Classic (2.x) screen"),
    (r"(^|/)one-hold\.", "a Classic (2.x) screen"),
    (r"(^|/)docs/app-docs(/|$)", "the 2.x manuals"),
    (r"\.php$", "a 2.x page"),
    (r"(^|/)(hrev-src|hpdf-src|hr25-src|" r"core" r"-source)(/|$)", "2.x product source"),
    (r"(^|/)eln-admin/(dev|demo-queue)(/|$)", "a Studio tool"),
    (r"(docbuilder|devpanel|dev-panel|qfix|demoqueue)", "a Studio tool"),
    (r"(^|/)transcripts(/|$)", "Studio records"),
    (r"(^|/)\.claude(/|$)", "Studio records"),
    (r"(^|/)\.git(/|$)", "a repository's own records"),
    (r"(^|/)\.env$", "a settings file with secrets"),
    (r"(^|/)(id_rsa|id_ecdsa|id_ed25519|id_dsa)(\.pub)?$", "a key"),
    (r"\.(p12|pfx|jks|keystore)$", "a key store"),
    (r"(^|/)\.(git-credentials|netrc|pgpass)$", "a credential file"),
    (r"(^|/)(llm-keys\.json|session-key)$", "a key"),
]
# A regular file with these endings is refused; a link to a Swarm secret (/run/secrets/...) is not.
KEY_ENDINGS = (".key", ".pem")
SECRET_LINK = "/run/secrets/"

# Refused in any text, base layers included.
SECRET_TEXT = [
    (rb"\bAKIA[0-9A-Z]{16}\b", "an AWS access key"),
    (rb"\bsk-ant-[A-Za-z0-9_-]{20,}", "an Anthropic key"),
    (rb"\bsk-(?:proj-)?[A-Za-z0-9]{32,}", "an API key"),
    (rb"\bgh[pousr]_[A-Za-z0-9]{36}\b", "a GitHub token"),
    (rb"\bxox[abpr]-[A-Za-z0-9-]{10,}", "a Slack token"),
]
# Refused in LabLynx's own files (listed or made by LabLynx's steps), never looked for in the base system's files.
LABLYNX_TEXT = [
    (rb"^\s*(?:import|from)\s+(?:pymysql|MySQLdb)\b", "imports a 2.x database driver"),
    (rb"ELN_DB_[A-Z]", "reads a 2.x database setting"),
    (rb"@2x-only|@dev-only", "carries a 2.x or Studio-only region"),
    (rb"one_package_migrate|client_migration_stores|migration-stores", "names a 2.x migration tool"),
    (rb"eln-lablynx-one-sync|deploy-repo/", "names 2.x's refresh or deployment copy"),
]
TEXT_LIMIT = 4 * 1024 * 1024

# A private key is key MATERIAL: a complete armored block (BEGIN line, optional header lines, a base64 body that decodes to
# real bytes, the matching END line), or a PuTTY key file. Text, docs or code that only mention the header are not keys.
_KEY_BLOCK = re.compile(
    rb"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----[ \t]*\r?\n"
    rb"((?:[A-Za-z][A-Za-z0-9-]*:[^\r\n]*\r?\n)*)"          # optional headers (Proc-Type:, DEK-Info:, Version:)
    rb"[ \t]*\r?\n?"
    rb"((?:[A-Za-z0-9+/=]{16,}[ \t]*\r?\n){1,})"             # the body
    rb"-----END \1-----")
_PUTTY_KEY = re.compile(rb"^PuTTY-User-Key-File-[23]: [\w-]+\r?\nEncryption: \S+\r?\nComment: [^\r\n]*\r?\nPublic-Lines: \d+\r?\n", re.M)


def has_private_key(data):
    for m in _KEY_BLOCK.finditer(data):
        body = b"".join(m.group(3).split())
        try:
            raw = base64.b64decode(body, validate=True)
        except ValueError:
            continue
        if len(raw) >= 32:
            return True
    return bool(_PUTTY_KEY.search(data))


class Refused(Exception):
    pass


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise Refused("cannot read %s: %s" % (path, e))


def plain(p):
    if not isinstance(p, str) or not p or p.startswith("/") or "\\" in p or ".." in p.split("/") or "*" in p or "?" in p:
        raise Refused("%r is not an exact relative file path (no wildcard, no ..)" % (p,))
    return p


def path_reasons(path):
    """Why a path (repository or image) is refused, if it is."""
    out = []
    for pat, why in FORBIDDEN_PATHS:
        if re.search(pat, path, re.I):
            out.append(why)
    return out


def text_reasons(data, owned):
    if len(data) > TEXT_LIMIT:
        data = data[:TEXT_LIMIT]
    out = [why for pat, why in SECRET_TEXT if re.search(pat, data)]
    if has_private_key(data):
        out.insert(0, "a private key")
    if owned:
        out += [why for pat, why in LABLYNX_TEXT if re.search(pat, data, re.M)]
    return out


def markers_text(data, markers):
    return ["carries the held-work marker %s" % m for m in markers if m.encode() in data]


def load_images(boundary_path):
    b = load_json(boundary_path)
    imgs = b.get("images")
    if not isinstance(imgs, dict) or not imgs:
        raise Refused("%s has no image lists (#114 R48 (1))" % boundary_path)
    for name, s in imgs.items():
        validate_spec(name, s)
    return b, imgs


def validate_spec(name, s):
    extra = set(s) - IMAGE_KEYS
    if extra:
        raise Refused("image %s: unknown keys %s" % (name, ", ".join(sorted(extra))))
    for k in ("record", "dockerfile", "bases", "files", "copies"):
        if k not in s:
            raise Refused("image %s lacks %r" % (name, k))
    if s["record"] not in RECORDS:
        raise Refused("image %s: record must be one of %s" % (name, ", ".join(RECORDS)))
    files = [plain(f) for f in s["files"]]
    if len(set(files)) != len(files):
        raise Refused("image %s lists a file twice" % name)
    if s["dockerfile"] not in files:
        raise Refused("image %s: its Dockerfile is not on its own list" % name)
    for f in s.get("inputs", []):
        if f not in files:
            raise Refused("image %s: recorded input %s is not on its own list" % (name, f))
    if s.get("lock") and s["lock"] not in files:
        raise Refused("image %s: its lock file is not on its own list" % name)
    for f in files:
        why = path_reasons(f)
        if why:
            raise Refused("image %s lists %s: %s" % (name, f, "; ".join(why)))
    for c in s["copies"]:
        if set(c) != {"from", "to"} or not c["to"].startswith("/"):
            raise Refused("image %s: each copy needs 'from' (repository path) and 'to' (absolute image path)" % name)
        src = c["from"]
        if src in (".", "./", "") or ".." in src.split("/"):
            raise Refused("image %s copies the whole repository (#114 R48 (1))" % name)
        if not covered(src, files):
            raise Refused("image %s copies %s, which names no listed file" % (name, src))
    for p in s.get("made", []) + s.get("owned", []):
        if not p.startswith("/"):
            raise Refused("image %s: made and owned paths are absolute image paths" % name)
    # KNOWN BASE-LAYER KEY FILES (third dry run, 2026-12-03, task 1177). The pinned upstream base can carry public key
    # material that is the same for everyone who pulls it: a library's built-in self-test keys, or a certificate's key
    # made when the base was built. Each is named here by exact path and SHA-256, with why, and is allowed ONLY in a
    # recorded base layer and ONLY with those exact bytes; "removed" means the image must not still hold it at the end.
    seen = set()
    for e in s.get("known_base_keys", []):
        if not isinstance(e, dict) or set(e) != KNOWN_KEY_FIELDS:
            raise Refused("image %s: each known base key needs exactly %s" % (name, ", ".join(sorted(KNOWN_KEY_FIELDS))))
        if not isinstance(e["path"], str) or not e["path"].startswith("/") or "*" in e["path"] or e["path"] in seen:
            raise Refused("image %s: a known base key needs one exact absolute path, named once" % name)
        if not re.fullmatch(r"[0-9a-f]{64}", str(e["sha256"])):
            raise Refused("image %s: known base key %s needs its SHA-256 (64 lowercase hex)" % (name, e["path"]))
        if not str(e["why"]).strip() or not isinstance(e["removed"], bool):
            raise Refused("image %s: known base key %s needs a reason and removed true or false" % (name, e["path"]))
        seen.add(e["path"])


def covered(src, files):
    return [f for f in files if (f == src) or (src.endswith("/") and f.startswith(src))]


def destinations(spec, files=None):
    """{image path: repository path} for every listed file a COPY puts in the image."""
    files = files if files is not None else spec["files"]
    out = {}
    for c in spec["copies"]:
        src, to = c["from"], c["to"]
        for f in covered(src, files):
            dest = to + f[len(src):] if src.endswith("/") else (to + os.path.basename(f) if to.endswith("/") else to)
            out[dest] = f
    return out


def lock_pins(text):
    pins = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9._-]+)==([A-Za-z0-9.+!_-]+)$", line.split(";")[0].strip())
        if not m:
            raise Refused("lock line %r is not name==version" % line)
        pins[norm_pkg(m.group(1))] = m.group(2)
    return pins


def norm_pkg(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def parse_dockerfile(text):
    """[(instruction, args)] with continuation lines joined and comments dropped."""
    out, cur = [], ""
    for raw in text.splitlines():
        s = raw.strip()
        if not cur and (not s or s.startswith("#")):
            continue
        if cur and s.startswith("#"):
            continue
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        cur += s
        parts = cur.split(None, 1)
        out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        cur = ""
    if cur:
        parts = cur.split(None, 1)
        out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return out


def dockerfile_reasons(name, spec, text, base_images):
    """The Dockerfile agrees with its list: pinned bases only, ADD never, and its COPY lines are exactly 'copies'."""
    bad, copies, stages = [], [], set()
    allowed = {}
    for k in spec["bases"]:
        img = (base_images.get("images") or {}).get(k)
        if not img:
            bad.append("names base %s, which build/base-images.json does not pin" % k)
            continue
        allowed[img["ref"] + "@" + img["digest"]] = k
    for ins, args in parse_dockerfile(text):
        if ins == "FROM":
            words = args.split()
            ref = words[0]
            if len(words) >= 3 and words[1].upper() == "AS":
                stages.add(words[2].lower())
            if ref.lower() in stages:
                continue
            if ref not in allowed:
                bad.append("FROM %s is not one of its pinned bases (%s)" % (ref, ", ".join(spec["bases"])))
        elif ins == "ADD":
            bad.append("uses ADD, which can fetch or unpack outside inputs; use COPY of a listed file")
        elif ins == "COPY":
            words = args.split()
            if words and words[0].startswith("["):
                bad.append("uses the JSON form of COPY, which this check does not read")
                continue
            if any(w.startswith("--from") for w in words):
                continue
            words = [w for w in words if not w.startswith("--")]
            if len(words) < 2:
                bad.append("has a COPY with no destination")
                continue
            for src in words[:-1]:
                copies.append({"from": src, "to": words[-1]})
    want = [dict(c) for c in spec["copies"]]
    if copies != want:
        bad.append("its COPY lines %s differ from the list's copies %s" % (
            json.dumps(copies), json.dumps(want)))
    return ["image %s: Dockerfile %s" % (name, b) for b in bad]
