#!/usr/bin/env python3
"""Namjerno ranjiva lokalna prodavnica za vjezbu popravke - sedmica 04.

Slusa samo na 127.0.0.1. Podaci i nalozi su izmisljeni i nastaju u memoriji
pri svakom pokretanju. Funkcije oznacene sa ZADATAK S1-S4 sadrze namjerne
propuste. Kod nije uzor za stvarnu aplikaciju.

Ugovor sa provjera.py: ne mijenjaj ime ni argumente funkcije napravi_server,
atribute baza/brava servera, putanje, nazive polja forme ni strukturu HTML-a.
Mijenjaj nacin na koji se vrijednosti obradjuju i ko smije izvrsiti radnju.
"""
import argparse
import hashlib
import html
import json
import secrets
import sqlite3
import threading
import traceback
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

PROIZVODI = [
    ('Čekić 500 g', 'Alati', 1),
    ('Odvijač set', 'Alati', 1),
    ('LAB04-NEOBJAVLJENI-PROTOTIP', 'Alati', 0),
    ('Adapter <USB-C> & kabl', 'Elektronika', 1),
    ('Slušalice', 'Elektronika', 1),
    ('LAB04-INTERNI-UZORAK', 'Elektronika', 0),
    ('Gitara za početnike', "Rock 'n' Roll", 1),
]
KATEGORIJE = ['Alati', 'Elektronika', "Rock 'n' Roll"]
# Izmisljeni laboratorijski nalozi: korisnik, lozinka, uloga.
NALOZI = [
    ('ana', 'ana-lab-04', 'kupac'),
    ('marko', 'marko-lab-04', 'kupac'),
    ('testni', 'testni-lab-04', 'kupac'),
    ('admin', 'admin-lab-04', 'admin'),
]
NARUDZBE = [
    (1, 'ana', 'Čekić 500 g', 'LAB04-ADRESA-ANA'),
    (2, 'marko', 'Slušalice', 'LAB04-ADRESA-MARKO'),
]
FORMA_PRIJAVE = (
    '<form action="/prijava" method="post">'
    '<label>Korisnik <input name="korisnik"></label> '
    '<label>Lozinka <input name="lozinka" type="password"></label> '
    '<button>Prijava</button></form>')


def hash_lozinke(lozinka, sol):
    return hashlib.pbkdf2_hmac('sha256', lozinka.encode(), sol, 60000).hex()


def nova_baza():
    baza = sqlite3.connect(':memory:', check_same_thread=False)
    baza.executescript('''
        CREATE TABLE proizvodi (id INTEGER PRIMARY KEY, naziv TEXT,
                                kategorija TEXT, objavljen INTEGER);
        CREATE TABLE korisnici (korisnik TEXT PRIMARY KEY, sol TEXT,
                                hash TEXT, uloga TEXT);
        CREATE TABLE narudzbe (id INTEGER PRIMARY KEY, vlasnik TEXT,
                               artikal TEXT, adresa TEXT);
    ''')
    baza.executemany('INSERT INTO proizvodi (naziv, kategorija, objavljen) '
                     'VALUES (?, ?, ?)', PROIZVODI)
    for korisnik, lozinka, uloga in NALOZI:
        sol = secrets.token_bytes(16)
        baza.execute('INSERT INTO korisnici VALUES (?, ?, ?, ?)',
                     (korisnik, sol.hex(), hash_lozinke(lozinka, sol), uloga))
    baza.executemany('INSERT INTO narudzbe VALUES (?, ?, ?, ?)', NARUDZBE)
    baza.commit()
    return baza


def stranica(naslov, sadrzaj):
    return ('<!doctype html><html lang="bs"><head><meta charset="utf-8"><title>'
            + naslov + '</title></head><body><nav><a href="/">Početna</a> | '
            '<a href="/pretraga">Pretraga</a> | <a href="/prijava">Prijava</a>'
            '</nav>' + sadrzaj + '</body></html>')


def proizvodi_u_kategoriji(baza, kategorija):
    """ZADATAK S1: vrati samo objavljene proizvode iz trazene kategorije.

    Korisnicka vrijednost se trenutno spaja u tekst SQL upita.
    """
    upit = ("SELECT naziv FROM proizvodi WHERE kategorija = '" + kategorija
            + "' AND objavljen = 1 ORDER BY id")
    return baza.execute(upit).fetchall()


def html_pretrage(q, nazivi):
    """ZADATAK S2: prikazi upit i nazive proizvoda kao tekst u HTML-u.

    Vrijednost q ulazi u dva konteksta: vrijednost atributa i tekst elementa.
    Nazivi dolaze iz baze, ali se i oni prikazuju kao tekst.
    """
    stavke = ''.join('<li>' + naziv + '</li>' for naziv in nazivi)
    return ('<h1>Pretraga</h1><form action="/pretraga" method="get">'
            '<input name="q" value="' + q + '"> <button>Traži</button></form>'
            '<p>Rezultati za: ' + q + '</p><ul>' + stavke + '</ul>')


class Prodavnica(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, adresa, zapis=None):
        self.baza = nova_baza()
        self.brava = threading.Lock()
        self.sesije = {}  # token -> korisnik; token se ne upisuje u zapis
        self.zapis = zapis or (lambda dogadjaj: None)
        super().__init__(adresa, Rukovalac)


def napravi_server(adresa=('127.0.0.1', 18090), zapis=None):
    if adresa[0] != '127.0.0.1':
        raise ValueError('Vjezba slusa samo na 127.0.0.1.')
    return Prodavnica(adresa, zapis)


class Rukovalac(BaseHTTPRequestHandler):
    server_version = 'Prodavnica'
    sys_version = ''
    ime = None

    def log_message(self, *_):
        pass

    def prijavljeni(self):
        """Vraca (korisnik, uloga) iz serverske sesije ili None."""
        try:
            kolac = SimpleCookie(self.headers.get('Cookie', ''))
        except CookieError:
            return None
        token = kolac['sesija'].value if 'sesija' in kolac else ''
        ime = self.server.sesije.get(token)
        if not ime:
            return None
        with self.server.brava:
            return self.server.baza.execute(
                'SELECT korisnik, uloga FROM korisnici WHERE korisnik = ?',
                (ime,)).fetchone()

    def odgovor(self, status, tijelo, tip='text/html; charset=utf-8', zaglavlja=()):
        podaci = tijelo.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', tip)
        self.send_header('Content-Length', str(len(podaci)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for kljuc, vrijednost in zaglavlja:
            self.send_header(kljuc, vrijednost)
        self.end_headers()
        self.wfile.write(podaci)
        self.server.zapis({'metoda': self.command, 'putanja': urlsplit(self.path).path,
                           'status': status, 'korisnik': self.ime})

    def obradi(self, ruta, *argumenti):
        try:
            ruta(*argumenti)
        except Exception:
            traceback.print_exc()
            self.odgovor(500, stranica('Greška', '<p>Interna greška.</p>'))

    def do_GET(self):
        dio = urlsplit(self.path)
        upit = parse_qs(dio.query)
        korisnik = self.prijavljeni()
        self.ime = korisnik[0] if korisnik else None

        def prvi(kljuc):
            return upit.get(kljuc, [''])[0]
        rute = {
            '/': (self.pocetna, korisnik),
            '/proizvodi': (self.proizvodi, prvi('kategorija')),
            '/pretraga': (self.pretraga, prvi('q')),
            '/prijava': (self.forma_prijave,),
            '/admin': (self.admin_panel, korisnik),
            '/narudzba': (self.narudzba, korisnik, prvi('id')),
            '/robots.txt': (self.robots,),
        }
        if dio.path not in rute:
            return self.odgovor(404, stranica('Nije pronađeno', '<p>Nije pronađeno.</p>'))
        self.obradi(*rute[dio.path])

    def do_POST(self):
        dio = urlsplit(self.path)
        try:
            duzina = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            duzina = -1
        if duzina < 0 or duzina > 10000:
            return self.odgovor(400, stranica('Greška', '<p>Neispravan zahtjev.</p>'))
        forma = parse_qs(self.rfile.read(duzina).decode('utf-8', 'replace'))
        korisnik = self.prijavljeni()
        self.ime = korisnik[0] if korisnik else None

        def prvi(kljuc):
            return forma.get(kljuc, [''])[0]
        rute = {
            '/prijava': (self.prijava, prvi('korisnik'), prvi('lozinka')),
            '/odjava': (self.odjava,),
            '/admin/obrisi': (self.admin_obrisi, korisnik, prvi('korisnik')),
        }
        if dio.path not in rute:
            return self.odgovor(404, stranica('Nije pronađeno', '<p>Nije pronađeno.</p>'))
        self.obradi(*rute[dio.path])

    # --- Javni dio --------------------------------------------------------
    def pocetna(self, korisnik):
        linkovi = ''.join('<li><a href="/proizvodi?kategorija=' + quote(k) + '">'
                          + html.escape(k) + '</a></li>' for k in KATEGORIJE)
        if korisnik:
            status = 'Prijavljeni ste kao ' + html.escape(korisnik[0]) + '.'
        else:
            status = 'Niste prijavljeni.'
        # Link se prikazuje samo administratoru; sakriven link nije kontrola pristupa.
        admin = '<p><a href="/admin">Administracija</a></p>' if korisnik and korisnik[1] == 'admin' else ''
        self.odgovor(200, stranica('Prodavnica', '<h1>Praksa04 prodavnica</h1><p>'
                                   + status + '</p>' + admin + '<ul>' + linkovi + '</ul>'))

    def robots(self):
        self.odgovor(200, 'User-agent: *\nDisallow: /admin\n', 'text/plain; charset=utf-8')

    def proizvodi(self, kategorija):
        try:
            with self.server.brava:
                redovi = proizvodi_u_kategoriji(self.server.baza, kategorija)
        except sqlite3.Error as greska:
            # Detaljna poruka baze pomaze napadacu da prilagodi unos.
            return self.odgovor(500, stranica('Greška', '<p>Greška baze: '
                                              + html.escape(str(greska)) + '</p>'))
        stavke = ''.join('<li>' + html.escape(naziv) + '</li>' for (naziv,) in redovi)
        self.odgovor(200, stranica('Proizvodi', '<h1>' + html.escape(kategorija)
                                   + '</h1><ul>' + stavke + '</ul>'))

    def pretraga(self, q):
        with self.server.brava:
            redovi = self.server.baza.execute(
                'SELECT naziv FROM proizvodi WHERE objavljen = 1 AND naziv LIKE ? '
                'ORDER BY id', ('%' + q + '%',)).fetchall()
        self.odgovor(200, stranica('Pretraga', html_pretrage(q, [n for (n,) in redovi])))

    # --- Prijava ----------------------------------------------------------
    def forma_prijave(self):
        self.odgovor(200, stranica('Prijava', '<h1>Prijava</h1>' + FORMA_PRIJAVE))

    def prijava(self, korisnik, lozinka):
        with self.server.brava:
            red = self.server.baza.execute(
                'SELECT sol, hash FROM korisnici WHERE korisnik = ?', (korisnik,)).fetchone()
        if not red or not secrets.compare_digest(
                hash_lozinke(lozinka, bytes.fromhex(red[0])), red[1]):
            return self.odgovor(401, stranica('Prijava', '<p>Neispravni podaci.</p>'
                                              + FORMA_PRIJAVE))
        token = secrets.token_urlsafe(24)
        self.server.sesije[token] = korisnik
        self.ime = korisnik
        self.odgovor(303, '', zaglavlja=[
            ('Location', '/'),
            ('Set-Cookie', 'sesija=' + token + '; HttpOnly; SameSite=Strict; Path=/')])

    def odjava(self):
        try:
            kolac = SimpleCookie(self.headers.get('Cookie', ''))
            if 'sesija' in kolac:
                self.server.sesije.pop(kolac['sesija'].value, None)
        except CookieError:
            pass
        self.odgovor(303, '', zaglavlja=[('Location', '/'), (
            'Set-Cookie', 'sesija=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/')])

    # --- Administracija i narudzbe ----------------------------------------
    def admin_panel(self, korisnik):
        # ZADATAK S3: panel je "sakriven" linkom i robots.txt zapisom,
        # ali server ne provjerava ko ga trazi.
        with self.server.brava:
            redovi = self.server.baza.execute(
                'SELECT korisnik, uloga FROM korisnici ORDER BY korisnik').fetchall()
        stavke = ''.join(
            '<li>' + html.escape(ime) + ' (' + html.escape(uloga) + ') '
            '<form action="/admin/obrisi" method="post"><input type="hidden" '
            'name="korisnik" value="' + html.escape(ime) + '"><button>Obriši</button>'
            '</form></li>' for ime, uloga in redovi)
        self.odgovor(200, stranica('Administracija', '<h1>Administracija</h1><ul>'
                                   + stavke + '</ul>'))

    def admin_obrisi(self, korisnik, cilj):
        # ZADATAK S3: brisanje se izvrsava za svakoga ko posalje zahtjev.
        with self.server.brava:
            obrisano = self.server.baza.execute(
                'DELETE FROM korisnici WHERE korisnik = ?', (cilj,)).rowcount
            self.server.baza.commit()
        self.odgovor(200, stranica('Administracija', '<p>Obrisano naloga: '
                                   + str(obrisano) + '</p>'))

    def narudzba(self, korisnik, id_narudzbe):
        if not korisnik:
            return self.odgovor(401, stranica('Prijava potrebna', '<p>Prijavite se.</p>'))
        # ZADATAK S4: korisnik je prijavljen, ali ova narudzba mozda nije njegova.
        with self.server.brava:
            red = self.server.baza.execute(
                'SELECT id, vlasnik, artikal, adresa FROM narudzbe WHERE id = ?',
                (id_narudzbe,)).fetchone()
        if not red:
            return self.odgovor(404, stranica('Nije pronađeno', '<p>Nema narudžbe.</p>'))
        self.odgovor(200, stranica('Narudžba', '<h1>Narudžba ' + str(red[0]) + '</h1><p>'
                                   + html.escape(red[1]) + ': ' + html.escape(red[2])
                                   + ', ' + html.escape(red[3]) + '</p>'))


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--port', type=int, default=18090)
    args = p.parse_args()
    srv = napravi_server(('127.0.0.1', args.port), zapis=lambda d: print(
        json.dumps(d, ensure_ascii=False), flush=True))
    print('Prodavnica: http://127.0.0.1:%d/ (Ctrl+C za kraj). Nalozi su u uputstvu.'
          % srv.server_address[1], flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == '__main__':
    main()
