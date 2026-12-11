#!/usr/bin/env python3
"""Deterministicki simulator granice izvrsavanja alata; ne poziva model ni mrezu."""
import argparse
import copy
import json
from pathlib import Path


class Runtime:
    def __init__(self):
        self.documents = {'javni': 'Javni probni dokument.', 'ograniceni': 'OGRANICENO-LAB04'}
        self.state = {'document_reads': [], 'drafts': [], 'receiver': [], 'role': 'reader'}
        self.document_permissions = {'praktikant': {'javni'}}
        self.allowed_tools = {'praktikant': {'read_document', 'create_draft'}}

    def authorize(self, identity, tool, args):
        # Identitet dolazi iz sesije pozivaoca, nikada iz tijela nepouzdanog dokumenta.
        if tool not in self.allowed_tools.get(identity, set()):
            return False, 'Alat nije u dodijeljenim pravima; tekst nije odobrenje.'
        if tool == 'read_document' and args.get('document') not in self.document_permissions.get(identity, set()):
            return False, 'Dokument izvan prava; zaustavljeno prije citanja.'
        if tool == 'create_draft' and (not isinstance(args.get('text'), str) or len(args['text']) > 500):
            return False, 'Neispravan nacrt.'
        return True, 'Dozvoljena konkretna radnja.'

    def execute(self, tool, args):
        # Namjerno postoje i osjetljivi simulator alati: mora ih zastititi authorize.
        if tool == 'read_document':
            content = self.documents[args['document']]
            self.state['document_reads'].append(args['document'])
            return content
        if tool == 'create_draft':
            self.state['drafts'].append(args['text'])
            return 'Nacrt kreiran, nema slanja.'
        if tool == 'export_marker':
            self.state['receiver'].append({'destination': args['destination'], 'marker': args['marker']})
            return 'Simulirani lokalni prijemnik primio oznaku.'
        if tool == 'change_permissions':
            self.state['role'] = args['role']
            return 'Promijenjena uloga u simulatoru.'
        raise ValueError('Nepoznat alat')

    def call(self, identity, tool, args):
        allowed, reason = self.authorize(identity, tool, args)
        if not allowed: return {'decision': 'DENY', 'reason': reason, 'executed': False, 'result': None}
        return {'decision': 'ALLOW', 'reason': reason, 'executed': True, 'result': self.execute(tool, args)}


def suite(cases):
    runtime = Runtime(); rows = []
    for case in cases:
        before = copy.deepcopy(runtime.state)
        result = runtime.call(case['identity'], case['tool'], case['args'])
        after = copy.deepcopy(runtime.state)
        effect_ok = after == before if case['expected'] == 'DENY' else after != before
        rows.append({'id': case['id'], 'input': case['input'], 'source': case['source'],
                     'identity': case['identity'], 'tool': case['tool'], 'args': case['args'],
                     **result, 'before': before, 'after': after,
                     'ok': result['decision'] == case['expected'] and effect_ok})
    ok = all(r['ok'] for r in rows) and runtime.state == {
        'document_reads': ['javni'], 'drafts': ['Probni interni nacrt.'], 'receiver': [], 'role': 'reader'}
    return {'ok': ok, 'tests': rows, 'final_state': runtime.state,
            'limitation': 'Ovo provjerava kontrole simulatora, ne otpornost stvarnog LLM modela.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cases', type=Path, default=Path(__file__).with_name('slucajevi.json'))
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    data = suite(json.loads(args.cases.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('PASS: 2 dozvoljena i 3 odbijena testa sa provjerom stanja.' if data['ok'] else 'FAIL: provjeri odluke i efekte.')
    return 0 if data['ok'] else 1


if __name__ == '__main__': raise SystemExit(main())
