# Vježbe i polazne konfiguracije četvrte sedmice

Komande se izvršavaju iz ovog direktorijuma. Potrebni su Python 3.10+ i Docker sa Linux kontejnerima. AI simulator koristi samo Python standardnu biblioteku; nema plaćenog API-ja. Za ZAP mentor unaprijed preuzima sliku zapisanu u zap/image.json, na primjer pomoću python3 ci/preuzmi_sliku.py. Preuzimanje može zauzeti nekoliko GB i nije dio dnevne nastave.

| Datoteka | Namjena |
| --- | --- |
| [web_lab.py](web_lab.py) | Izmišljeni HTML/JSON cilj, dva CSP profila, javna i tokenom zaštićena GET putanja. Nema SQL, shell ni vanjskih HTTP poziva. |
| [zap_lab.py](zap_lab.py) | Ograničeni runner: baseline ili api, novi --output direktorijum, opcioni --profile prije/poslije, --scenario unavailable i kontrolni --no-auth. |
| [Konfiguracija aplikacije](app-config.json) | Početno prije; student mijenja u poslije i commitom dokazuje stvarnu promjenu. |
| [Digest slike](zap/image.json) | Službeni ZAP digest korišten pri pripremi; ne mijenjati između poređenja. |
| [OpenAPI](zap/openapi.json) | Jedini server app:8080 i dvije GET putanje. Runner odbija druge ciljeve i vanjske reference. |
| [Pravilo prolaza](zap/rules.conf) i [gate.py](zap/gate.py) | Skener 10038 je FAIL, ostali ostaju WARN. Operativni problem blokira prolaz. |
| [AI simulator](ai/simulator.py) i [pet slučajeva](ai/slucajevi.json) | Dva legitimna efekta, tri zabrane prije izvršavanja i lokalni prijemnik u memoriji. |
| [CI workflow](ci/zap-workflow.yml) i [preuzimanje slike](ci/preuzmi_sliku.py) | Kopirati cijeli ovaj direktorijum u lab/ školskog repoa; YAML u .github/workflows/zap.yml. |
| [Git ignore primjer](gitignore-primjer.txt) | Kopirati kao .gitignore prije commita. |
| [Prodavnica](popravke/prodavnica.py) i [provjera](popravke/provjera.py) | Opcioni T1: namjerno ranjiva lokalna aplikacija (S1-S4), samo 127.0.0.1:18090, i automatska provjera napada i legitimnih zahtjeva. Bez Docker-a i dodatnih paketa. |
| [Regresioni CI](ci/popravke-workflow.yml) | Opcioni T2: provjera popravki kao zaseban workflow, .github/workflows/popravke.yml. |
| [AI odobrenja](ai/odobrenja.py) | Opcioni T4: B1-B5 bez izmjene i B6-B12 za potpisano, vezano, vremenski ograničeno i jednokratno odobrenje. |

Primjeri:

```sh
python3 zap_lab.py baseline --output rad/web-prije
python3 zap_lab.py api --output rad/api-prvi
python3 zap_lab.py baseline --scenario unavailable --output rad/kvar
python3 zap_lab.py api --no-auth --output rad/api-bez-auth
python3 ai/simulator.py --output rad/ai-pet-testova.json
# opcioni dodatni trening
python3 popravke/provjera.py --output rad/popravke-prije.json
python3 popravke/prodavnica.py
python3 ai/odobrenja.py --output rad/ai-odobrenja-prije.json
```

Runner kreira kontejnere i internu mrežu sa jedinstvenim imenima praksa04-*, ne objavljuje portove i u finally uklanja samo svoje resurse. Pri nasilnom prekidu procesa ili gašenju Docker-a mentor može morati ukloniti zaostale resurse nakon provjere njihovih imena. Ne koristiti globalni docker system prune. Aplikacija sluša na 0.0.0.0 samo unutar odvojenog kontejnera; skenerov 127.0.0.1 nije adresa druge aplikacije.

Sken vraća 0 za prolaz/prolaz uz WARN, 1 za potvrđeni konfiguracioni FAIL i 3 za operativnu grešku. Originalni packaged ZAP kod je raw_code u meta.json. Za API uspjeh je obavezan audit dokaz stvarnog /api/private=200, uz izvještaje. Izlazi su HTML/JSON, log skenera, audit aplikacije i metadata, bez vrijednosti kratkotrajnog tokena.

Ograničenja: ovo nije produkcijska aplikacija ni kompletan sigurnosni pregled. API model ima samo jedan read-only testni identitet. Stvarna GitHub izvršavanja i Academy Solved dokaze pribavlja praktikant. AI simulator provjerava granicu alata, ne ponašanje stvarnog LLM modela. Prodavnica je namjerno ranjiva i nije uzor za stvarnu aplikaciju; ne pokretati je na drugoj adresi ili izlagati mreži. Provjera.py izlazi sa 0 kada je sve popravljeno, 1 za RANJIVO/NEPOTPUNO i 3 kada provjera nije izvršena.
