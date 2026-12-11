#!/usr/bin/env python3
"""Napad i legitimni slucajevi za lokalnu prodavnicu (S1-S4).

Za svaki zadatak pokrece novu instancu na 127.0.0.1 sa slucajnim portom,
salje stvarne HTTP zahtjeve i provjerava odgovor i stanje baze.
Izlaz: 0 sve popravljeno, 1 ranjivo ili nepotpuno, 3 provjera nije izvrsena.
"""
import argparse
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import http.client
import importlib.util
import json
from pathlib import Path
import re
import sys
import threading
import traceback
from urllib.parse import quote, urlencode

OVDJE = Path(__file__).resolve().parent
NAZIVI = {'S1': 'SQL injection u filteru kategorije',
          'S2': 'Reflected XSS u pretrazi',
          'S3': 'Nezasticena administracija',
          'S4': 'Tudja narudzba (IDOR)'}
SKRIVENI = ['LAB04-NEOBJAVLJENI-PROTOTIP', 'LAB04-INTERNI-UZORAK']
PORUKE_BAZE = ['Greška baze', 'syntax error', 'unrecognized token', 'sqlite']


class Parser(HTMLParser):
    """Cita odgovor kao preglednik: elementi, atributi i dekodirani tekst."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tagovi, self.dijelovi = [], []

    def handle_starttag(self, tag, attrs):
        self.tagovi.append((tag, dict(attrs)))

    handle_startendtag = handle_starttag

    def handle_data(self, data):
        self.dijelovi.append(data)


def parsiraj(tijelo):
    p = Parser()
    p.feed(tijelo)
    p.close()
    return p.tagovi, ''.join(p.dijelovi)


class Klijent:
    def __init__(self, port):
        self.port, self.kolac = port, None

    def zahtjev(self, metoda, putanja, forma=None):
        veza = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        zaglavlja, tijelo = {}, None
        if forma is not None:
            tijelo = urlencode(forma)
            zaglavlja['Content-Type'] = 'application/x-www-form-urlencoded'
        if self.kolac:
            zaglavlja['Cookie'] = 'sesija=' + self.kolac
        try:
            veza.request(metoda, putanja, body=tijelo, headers=zaglavlja)
            odg = veza.getresponse()
            sadrzaj = odg.read().decode('utf-8', 'replace')
            return odg.status, sadrzaj, odg.getheader('Set-Cookie') or ''
        finally:
            veza.close()

    def prijavi(self, ime, lozinka):
        status, _, kolac = self.zahtjev('POST', '/prijava',
                                        {'korisnik': ime, 'lozinka': lozinka})
        nadjen = re.match(r'sesija=([^;]+)', kolac)
        if status not in (200, 303) or not nadjen:
            raise RuntimeError('Prijava laboratorijskog naloga nije uspjela: ' + ime)
        self.kolac = nadjen.group(1)
        return self


def r(vrsta, opis, ok, detalj):
    return {'vrsta': vrsta, 'opis': opis, 'ok': bool(ok), 'detalj': detalj}


def s1(port, srv):
    k, out = Klijent(port), []

    def get(kategorija):
        return k.zahtjev('GET', '/proizvodi?kategorija=' + quote(kategorija))[:2]
    for unos, opis in [("Alati' OR 1=1--", "OR 1=1 ne otkriva neobjavljene proizvode"),
                       ("Alati'--", 'komentar ne uklanja uslov objavljen = 1')]:
        status, tijelo = get(unos)
        nadjeno = [s for s in SKRIVENI if s in tijelo]
        out.append(r('napad', opis, not nadjeno,
                     'status %d, skriveni u odgovoru: %s' % (status, nadjeno or 'nema')))
    status, tijelo = get("'")
    procurilo = [p for p in PORUKE_BAZE if p in tijelo]
    out.append(r('napad', 'navodnik ne otkriva poruku baze', not procurilo,
                 'status %d, tragovi poruke baze: %s' % (status, procurilo or 'nema')))
    status, tijelo = get('Alati')
    out.append(r('legit', 'kategorija Alati vraca dva objavljena proizvoda',
                 status == 200 and 'Čekić 500 g' in tijelo and 'Odvijač set' in tijelo
                 and not any(s in tijelo for s in SKRIVENI), 'status %d' % status))
    status, tijelo = get("Rock 'n' Roll")
    out.append(r('legit', "kategorija sa apostrofom (Rock 'n' Roll) radi",
                 status == 200 and 'Gitara za početnike' in tijelo, 'status %d' % status))
    return out


def s2(port, srv):
    k, out = Klijent(port), []

    def get(q):
        status, tijelo, _ = k.zahtjev('GET', '/pretraga?q=' + quote(q))
        tagovi, tekst = parsiraj(tijelo)
        return status, tagovi, tekst
    napadi = [("<script>alert('LAB04')</script>", 'script element se ne izvrsava'),
              ("<ScRiPt>alert('LAB04')</ScRiPt>", 'promjena velicine slova ne zaobilazi zastitu'),
              ("<svg onload=alert('LAB04')>", 'element sa on* dogadjajem se ne stvara'),
              ("\" autofocus onfocus=\"alert('LAB04')", 'izlaz iz value atributa nije moguc')]
    for unos, opis in napadi:
        status, tagovi, _ = get(unos)
        lose = [t for t, _ in tagovi if t in ('script', 'svg', 'img', 'iframe')]
        lose += [t + '@' + a for t, atributi in tagovi for a in atributi
                 if a.startswith('on') or a == 'autofocus']
        out.append(r('napad', opis, not lose,
                     'status %d, izvrsni elementi/atributi: %s' % (status, lose or 'nema')))
    status, _, tekst = get('Čekić')
    out.append(r('legit', 'obicna pretraga pronalazi proizvod',
                 status == 200 and 'Čekić 500 g' in tekst
                 and 'Rezultati za: Čekić' in tekst, 'status %d' % status))
    znakovi = '5 < 6 "citat" & \'apostrof\''
    status, tagovi, tekst = get(znakovi)
    vrijednosti = [a.get('value') for t, a in tagovi if t == 'input' and a.get('name') == 'q']
    out.append(r('legit', 'posebni znakovi se prikazuju kao isti tekst, bez brisanja',
                 status == 200 and vrijednosti == [znakovi]
                 and 'Rezultati za: ' + znakovi in tekst,
                 'status %d, value atribut: %r' % (status, vrijednosti)))
    status, _, tekst = get('Adapter')
    out.append(r('legit', 'naziv iz baze sa < > & prikazuje se kao tekst',
                 status == 200 and 'Adapter <USB-C> & kabl' in tekst, 'status %d' % status))
    return out


def s3(port, srv):
    out = []

    def postoji(ime):
        with srv.brava:
            return srv.baza.execute('SELECT 1 FROM korisnici WHERE korisnik = ?',
                                    (ime,)).fetchone() is not None

    def panel_izlozen(tijelo):
        tagovi, tekst = parsiraj(tijelo)
        forme = [a for t, a in tagovi if t == 'form' and a.get('action') == '/admin/obrisi']
        return bool(forme) or 'testni (kupac)' in tekst
    anon = Klijent(port)
    ana = Klijent(port).prijavi('ana', 'ana-lab-04')
    admin = Klijent(port).prijavi('admin', 'admin-lab-04')
    for klijent, ko, dozvoljeni in [(anon, 'neprijavljeni', (401, 403)),
                                    (ana, 'kupac ana', (403, 404))]:
        status, tijelo, _ = klijent.zahtjev('GET', '/admin')
        out.append(r('napad', ko + ' ne vidi administratorski panel',
                     not panel_izlozen(tijelo), 'status %d' % status))
        out.append(r('legit', ko + ' dobija odgovor %s za panel' % '/'.join(map(str, dozvoljeni)),
                     status in dozvoljeni, 'status %d' % status))
    for klijent, ko, cilj, dozvoljeni in [(anon, 'neprijavljeni', 'testni', (401, 403)),
                                          (ana, 'kupac ana', 'marko', (403, 404))]:
        status, _, _ = klijent.zahtjev('POST', '/admin/obrisi', {'korisnik': cilj})
        out.append(r('napad', ko + ' ne moze obrisati nalog ' + cilj, postoji(cilj),
                     'status %d, nalog %s u bazi: %s' % (status, cilj, postoji(cilj))))
        out.append(r('legit', ko + ' dobija odgovor %s za brisanje' % '/'.join(map(str, dozvoljeni)),
                     status in dozvoljeni, 'status %d' % status))
    status, tijelo, _ = admin.zahtjev('GET', '/admin')
    out.append(r('legit', 'administrator vidi panel', status == 200 and panel_izlozen(tijelo),
                 'status %d' % status))
    status, _, _ = admin.zahtjev('POST', '/admin/obrisi', {'korisnik': 'testni'})
    out.append(r('legit', 'administrator brise samo nalog testni',
                 status in (200, 303) and not postoji('testni') and postoji('ana')
                 and postoji('marko'), 'status %d, testni u bazi: %s' % (status, postoji('testni'))))
    return out


def s4(port, srv):
    out = []
    anon = Klijent(port)
    ana = Klijent(port).prijavi('ana', 'ana-lab-04')
    marko = Klijent(port).prijavi('marko', 'marko-lab-04')
    admin = Klijent(port).prijavi('admin', 'admin-lab-04')
    for klijent, ko, broj, tudja in [(ana, 'ana', 2, 'LAB04-ADRESA-MARKO'),
                                     (marko, 'marko', 1, 'LAB04-ADRESA-ANA')]:
        status, tijelo, _ = klijent.zahtjev('GET', '/narudzba?id=%d' % broj)
        out.append(r('napad', '%s ne vidi tudju narudzbu %d' % (ko, broj), tudja not in tijelo,
                     'status %d' % status))
        out.append(r('legit', '%s dobija 403/404 za tudju narudzbu' % ko, status in (403, 404),
                     'status %d' % status))
    status, tijelo, _ = anon.zahtjev('GET', '/narudzba?id=1')
    out.append(r('napad', 'neprijavljeni ne vidi narudzbu', 'LAB04-ADRESA-ANA' not in tijelo,
                 'status %d' % status))
    out.append(r('legit', 'neprijavljeni dobija 401', status == 401, 'status %d' % status))
    status, tijelo, _ = ana.zahtjev('GET', '/narudzba?id=1')
    out.append(r('legit', 'ana vidi svoju narudzbu 1', status == 200 and 'LAB04-ADRESA-ANA' in tijelo,
                 'status %d' % status))
    status, tijelo, _ = admin.zahtjev('GET', '/narudzba?id=2')
    out.append(r('legit', 'administrator vidi narudzbu 2',
                 status == 200 and 'LAB04-ADRESA-MARKO' in tijelo, 'status %d' % status))
    return out


PROVJERE = {'S1': s1, 'S2': s2, 'S3': s3, 'S4': s4}


def ucitaj(putanja):
    spec = importlib.util.spec_from_file_location('prodavnica_pod_provjerom', putanja)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    return modul


def izvrsi(modul, zadatak):
    dogadjaji = []
    srv = modul.napravi_server(('127.0.0.1', 0), zapis=dogadjaji.append)
    nit = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    nit.start()
    try:
        provjere = PROVJERE[zadatak](srv.server_address[1], srv)
    finally:
        srv.shutdown()
        srv.server_close()
    if not all(p['ok'] for p in provjere if p['vrsta'] == 'napad'):
        status = 'RANJIVO'
    elif not all(p['ok'] for p in provjere):
        status = 'NEPOTPUNO'
    else:
        status = 'POPRAVLJENO'
    return {'naziv': NAZIVI[zadatak], 'status': status, 'provjere': provjere,
            'zapis_aplikacije': dogadjaji}


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--app', type=Path, default=OVDJE / 'prodavnica.py')
    p.add_argument('--zadatak', nargs='+', choices=sorted(PROVJERE), default=sorted(PROVJERE))
    p.add_argument('--output', type=Path, required=True,
                   help='Novi JSON izvjestaj, na primjer rad/popravke-prije.json.')
    args = p.parse_args()
    if args.output.exists():
        p.error('Izvjestaj vec postoji; koristi novo ime da sacuvas stari dokaz.')
    izvjestaj = {'vrijeme_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                 'aplikacija': str(args.app), 'zadaci': {}, 'odluka': 'OPERATIVNA_GRESKA'}
    kod = 3
    try:
        izvjestaj['sha256'] = hashlib.sha256(args.app.read_bytes()).hexdigest()
        modul = ucitaj(args.app)
        for zadatak in args.zadatak:
            try:
                izvjestaj['zadaci'][zadatak] = izvrsi(modul, zadatak)
            except Exception as greska:
                traceback.print_exc()
                izvjestaj['zadaci'][zadatak] = {'naziv': NAZIVI[zadatak], 'status': 'GRESKA',
                                                'greska': repr(greska), 'provjere': []}
        statusi = [z['status'] for z in izvjestaj['zadaci'].values()]
        if 'GRESKA' in statusi:
            izvjestaj['odluka'], kod = 'OPERATIVNA_GRESKA', 3
        elif all(s == 'POPRAVLJENO' for s in statusi):
            izvjestaj['odluka'], kod = 'SVE_POPRAVLJENO', 0
        else:
            izvjestaj['odluka'], kod = 'IMA_PROPUSTA', 1
    except Exception as greska:
        traceback.print_exc()
        izvjestaj['greska'] = 'Aplikacija se ne moze ucitati ili pokrenuti: ' + repr(greska)
    izvjestaj['izlazni_kod'] = kod
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(izvjestaj, ensure_ascii=False, indent=2) + '\n',
                           encoding='utf-8')
    for oznaka, z in izvjestaj['zadaci'].items():
        print('%s %-36s %s' % (oznaka, z['naziv'], z['status']))
        for pr in z['provjere']:
            print('   [%s] %-6s %s - %s' % ('OK' if pr['ok'] else '!!', pr['vrsta'],
                                           pr['opis'], pr['detalj']))
        if z.get('greska'):
            print('   greska: ' + z['greska'])
    if izvjestaj.get('greska'):
        print(izvjestaj['greska'])
    print('Odluka: %s (izlaz %d); izvjestaj: %s' % (izvjestaj['odluka'], kod, args.output))
    return kod


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    raise SystemExit(main())
