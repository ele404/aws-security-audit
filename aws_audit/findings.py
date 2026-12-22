"""
findings.py - Tipo Finding condiviso, gravita', punteggio di rischio e utilita'.

Tutti i moduli di controllo (S3, EC2, IAM, CloudTrail) usano lo stesso Finding e
le stesse funzioni di ordinamento/filtro/punteggio. Niente chiamate ad AWS qui.
"""

from dataclasses import asdict, dataclass

# Gravita' dal piu' basso al piu' alto. E' una valutazione approssimativa, non uno standard.
SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# Peso di ogni problema nel punteggio di rischio. Numeri scelti da me: servono a
# confrontare due scansioni dello stesso account, non a "certificare" nulla.
SEVERITY_WEIGHTS = {"INFO": 0, "LOW": 1, "MEDIUM": 5, "HIGH": 15, "CRITICAL": 40}

# (punteggio minimo, etichetta), dal piu' alto al piu' basso
RATINGS = [(70, "Critical"), (40, "High"), (15, "Moderate"), (1, "Low"), (0, "Clean")]


@dataclass
class Finding:
    """Un problema trovato su una risorsa di un account AWS."""

    service: str              # "s3", "ec2", "iam" oppure "cloudtrail"
    resource: str             # nome del bucket, id del security group, utente, ecc.
    severity: str             # uno dei valori di SEVERITIES
    title: str                # titolo breve
    detail: str               # spiegazione con i dettagli
    region: str = "global"    # regione della risorsa, o "global"
    remediation: str = ""     # come sistemare
    evidence: str = ""        # prova sintetica (una riga)

    def to_dict(self):
        return asdict(self)


def valid_severity(severity):
    """Controllo interno: solleva un errore se qualcuno scrive una gravita' non prevista."""
    if severity not in SEVERITY_RANK:
        raise ValueError(f"unknown severity: {severity!r}")
    return severity


def sort_findings(findings):
    """Dal piu' grave al meno grave, poi per servizio, regione e risorsa."""
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.service, f.region, f.resource))


def filter_findings(findings, minimum):
    """Tiene solo i risultati con gravita' pari o superiore a `minimum`."""
    floor = SEVERITY_RANK[minimum]
    return [f for f in findings if SEVERITY_RANK[f.severity] >= floor]


def count_by_severity(findings):
    """Restituisce {gravita': quantita'} per ogni livello."""
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def risk_score(findings):
    """Somma dei pesi di tutti i problemi, con tetto a 100."""
    return min(100, sum(SEVERITY_WEIGHTS[f.severity] for f in findings))


def risk_rating(score):
    """Etichetta a parole per un punteggio."""
    for floor, name in RATINGS:
        if score >= floor:
            return name
    return "Clean"


def score_by_resource(findings):
    """Punteggio per risorsa, dal piu' alto al piu' basso: [(nome, punteggio)]."""
    totals = {}
    for finding in findings:
        key = f"{finding.service}:{finding.resource}"
        totals[key] = totals.get(key, 0) + SEVERITY_WEIGHTS[finding.severity]
    return sorted(((name, points) for name, points in totals.items() if points > 0),
                  key=lambda item: (-item[1], item[0]))
