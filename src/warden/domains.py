"""Registrable-domain grouping for the read-only recon inventory.

The daemon does not perform DNS or public-suffix lookups here.  This module
keeps a small local table of common multi-label public suffixes (for example
``co.uk`` and ``com.au``) and otherwise uses the last two DNS labels.  That is
enough to keep an observed apex domain separate from its subdomains without
introducing a network dependency; uncommon private or delegated suffixes can
still be reviewed as an explicit host in the console.
"""

from __future__ import annotations

import ipaddress


# Common ICANN second-level suffixes.  This is deliberately a static, local
# lookup: inventory grouping must work offline and must never make a network
# request merely to render a page.
COMMON_SECOND_LEVEL = frozenset({
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "mod.uk", "net.uk",
    "nhs.uk", "org.uk", "plc.uk", "police.uk", "sch.uk",
    "ac.jp", "ad.jp", "co.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp", "ne.jp",
    "or.jp", "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au",
    "id.au", "co.nz", "net.nz", "org.nz", "ac.nz", "geek.nz", "gen.nz",
    "govt.nz", "kiwi.nz", "maori.nz", "school.nz", "co.in", "firm.in",
    "gen.in", "ind.in", "net.in", "org.in", "ac.in", "edu.in", "gov.in",
    "res.in", "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br",
    "art.br", "blog.br", "eco.br", "co.za", "net.za", "org.za", "gov.za",
    "ac.za", "web.za", "com.mx", "net.mx", "org.mx", "edu.mx", "gob.mx",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "av.tr", "biz.tr",
    "gen.tr", "info.tr", "k12.tr", "name.tr", "tel.tr", "web.tr",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg", "per.sg",
    "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "idv.hk",
    "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw",
    "co.kr", "ne.kr", "or.kr", "re.kr", "pe.kr", "go.kr", "mil.kr",
    "ac.kr", "hs.kr", "ms.kr", "es.kr", "sc.kr", "kg.kr",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.ar", "net.ar", "org.ar", "gov.ar", "edu.ar", "int.ar", "mil.ar",
    "com.co", "net.co", "org.co", "edu.co", "gov.co", "mil.co", "nom.co",
    "com.pe", "net.pe", "org.pe", "edu.pe", "gob.pe", "mil.pe", "nom.pe",
    "com.ve", "co.ve", "net.ve", "org.ve", "edu.ve", "gov.ve", "mil.ve",
    "com.ec", "net.ec", "org.ec", "edu.ec", "gov.ec", "gob.ec", "mil.ec",
    "com.uy", "net.uy", "org.uy", "edu.uy", "gov.uy", "mil.uy",
    "com.py", "net.py", "org.py", "edu.py", "gov.py", "mil.py",
    "com.bo", "net.bo", "org.bo", "edu.bo", "gov.bo", "mil.bo", "int.bo",
    "com.do", "net.do", "org.do", "edu.do", "gov.do", "mil.do",
    "com.gt", "net.gt", "org.gt", "edu.gt", "gob.gt", "mil.gt", "ind.gt",
    "com.sv", "net.sv", "org.sv", "edu.sv", "gov.sv", "gob.sv", "mil.sv",
    "com.hn", "net.hn", "org.hn", "edu.hn", "gov.hn", "mil.hn",
    "com.ni", "net.ni", "org.ni", "edu.ni", "gob.ni", "mil.ni",
    "com.pa", "net.pa", "org.pa", "edu.pa", "gob.pa", "mil.pa",
    "com.eg", "net.eg", "org.eg", "edu.eg", "gov.eg", "mil.eg",
    "com.sa", "net.sa", "org.sa", "edu.sa", "gov.sa", "med.sa", "pub.sa",
    "com.ae", "net.ae", "org.ae", "ac.ae", "gov.ae", "mil.ae", "sch.ae",
    "co.il", "net.il", "org.il", "ac.il", "gov.il", "k12.il", "muni.il",
    "com.ua", "net.ua", "org.ua", "edu.ua", "gov.ua", "in.ua",
    "com.pl", "net.pl", "org.pl", "edu.pl", "gov.pl", "info.pl", "biz.pl",
    "co.at", "or.at", "ac.at", "gv.at", "com.ru", "net.ru", "org.ru",
    "pp.ru", "co.th", "in.th", "ac.th", "go.th", "net.th", "or.th",
    "com.my", "net.my", "org.my", "edu.my", "gov.my", "mil.my",
    "com.ph", "net.ph", "org.ph", "edu.ph", "gov.ph", "mil.ph", "ngo.ph",
    "com.id", "net.id", "org.id", "web.id", "ac.id", "sch.id", "go.id",
    "mil.id", "my.id", "biz.id", "co.id", "com.vn", "net.vn", "org.vn",
    "edu.vn", "gov.vn", "ac.vn", "biz.vn", "info.vn", "name.vn",
    "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk", "ac.pk", "biz.pk",
    "com.bd", "net.bd", "org.bd", "edu.bd", "gov.bd", "ac.bd", "mil.bd",
    "com.np", "net.np", "org.np", "edu.np", "gov.np", "ac.np", "mil.np",
    "com.lk", "net.lk", "org.lk", "edu.lk", "gov.lk", "ac.lk", "mil.lk",
    "com.ng", "net.ng", "org.ng", "edu.ng", "gov.ng", "ac.ng", "mil.ng",
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "sc.ke", "me.ke",
    "co.tz", "ac.tz", "go.tz", "ne.tz", "or.tz", "sc.tz", "mil.tz",
    "co.ug", "ac.ug", "go.ug", "ne.ug", "or.ug", "sc.ug", "mil.ug",
    "co.zw", "ac.zw", "gov.zw", "mil.zw", "org.zw",
    "co.bw", "org.bw", "co.mz", "org.mz", "ac.mz", "gov.mz", "edu.mz",
    "co.ao", "ed.ao", "gv.ao", "it.ao", "og.ao", "pb.ao",
    "co.ma", "net.ma", "org.ma", "ac.ma", "gov.ma",
    "com.gh", "net.gh", "org.gh", "edu.gh", "gov.gh", "mil.gh",
    "com.et", "net.et", "org.et", "edu.et", "gov.et", "mil.et",
    "com.sd", "net.sd", "org.sd", "edu.sd", "gov.sd", "mil.sd",
    "com.ly", "net.ly", "org.ly", "edu.ly", "gov.ly", "mil.ly",
    "com.dz", "net.dz", "org.dz", "edu.dz", "gov.dz", "mil.dz",
    "com.tn", "net.tn", "org.tn", "edu.tn", "gov.tn", "mil.tn",
    "com.mu", "net.mu", "org.mu", "edu.mu", "gov.mu", "ac.mu", "co.mu",
    "com.fj", "net.fj", "org.fj", "ac.fj", "gov.fj", "mil.fj",
    "com.pg", "net.pg", "org.pg", "ac.pg", "gov.pg", "mil.pg",
    "com.sb", "net.sb", "org.sb", "edu.sb", "gov.sb",
    "com.ws", "net.ws", "org.ws", "edu.ws", "gov.ws",
    "com.to", "net.to", "org.to", "edu.to", "gov.to",
    "com.tv", "net.tv", "org.tv", "edu.tv", "gov.tv",
    "com.cc", "net.cc", "org.cc", "edu.cc", "com.io", "net.io", "org.io",
    "co.io", "co.gg", "co.je", "com.ai", "net.ai", "org.ai", "co.ai",
    "co.cr", "or.cr", "ac.cr", "go.cr", "ed.cr", "fi.cr", "sa.cr",
    "com.ag", "net.ag", "org.ag", "co.ag", "nom.ag",
    "com.bb", "net.bb", "org.bb", "edu.bb", "gov.bb",
    "com.bs", "net.bs", "org.bs", "edu.bs", "gov.bs",
    "com.bz", "net.bz", "org.bz", "edu.bz", "gov.bz",
    "com.cu", "net.cu", "org.cu", "edu.cu", "gov.cu", "inf.cu",
    "com.gy", "net.gy", "org.gy", "co.gy",
    "com.jm", "net.jm", "org.jm", "edu.jm", "gov.jm", "mil.jm",
    "com.kn", "net.kn", "org.kn", "edu.kn", "gov.kn",
    "com.lc", "net.lc", "org.lc", "edu.lc", "gov.lc",
    "com.vc", "net.vc", "org.vc", "edu.vc", "gov.vc",
    "com.tt", "net.tt", "org.tt", "edu.tt", "gov.tt",
    "com.gd", "net.gd", "org.gd", "edu.gd", "gov.gd",
    "com.dm", "net.dm", "org.dm", "edu.dm", "gov.dm",
    "com.ky", "net.ky", "org.ky", "edu.ky", "gov.ky",
    "com.tc", "net.tc", "org.tc", "edu.tc", "gov.tc",
    "com.vg", "net.vg", "org.vg", "edu.vg", "gov.vg",
    "com.ms", "net.ms", "org.ms", "edu.ms", "gov.ms",
    "co.im", "net.im", "org.im", "ac.im", "gov.im",
})


def registrable_domain(host: str) -> str:
    """Return the best-effort registrable domain for an observed host.

    IP addresses and single-label hosts are not domain inventory rows.  The
    result is lower-case and never contains a port, path or trailing dot.
    """
    if not isinstance(host, str):
        return ""
    value = host.strip().lower().rstrip(".")
    if not value or ":" in value or any(character.isspace() for character in value):
        return ""
    try:
        ipaddress.ip_address(value)
        return ""
    except ValueError:
        pass
    labels = value.split(".")
    if len(labels) < 2 or any(not label for label in labels):
        return ""
    suffix = ".".join(labels[-2:])
    if suffix in COMMON_SECOND_LEVEL and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix


__all__ = ["COMMON_SECOND_LEVEL", "registrable_domain"]
