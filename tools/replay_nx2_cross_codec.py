#!/usr/bin/env python3
"""Independent cross-codec semantic replay, not byte-exact encoder approval.
Public fixture corpus only. The original strict verifier remains unchanged.
"""
import hashlib,json,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import nx2_independent as n

def replay(directory):
    p=pathlib.Path(directory); v=json.loads((p/'vectors.json').read_text()); pin=bytes.fromhex(v['signer_public'])
    assert v['kat'] and n.name_table_digests()==(n._NT['fold_digest'],n._NT['nfc_digest'])
    counts={'semantic_pass':0,'raw_byte_exact':0,'compressed_byte_exact':0,'compressed_alternate_encoding':0}; fails=[]
    seen=set()
    for c in v['cases']:
        f=pathlib.PurePosixPath(c['file']); assert len(f.parts)==2 and f.parts[0]=='archives' and f.name not in seen; seen.add(f.name)
        data=(p/f).read_bytes(); assert len(data)<=16<<20
        pw=n.vi.prepare_password(c['password'].encode()) if c.get('password') else None
        rc=n.vi.XWingKey(bytes.fromhex(c['recipient_seed'])) if c.get('recipient_seed') else None
        policy={'mode':c['mode'],'max_slots':n.L['max_slots'],'max_memory_kib':262144,'max_work':n.L['max_operation_work_kib_passes']}
        try:
            cat, files=n.extract(data,pin,policy,pw,rc); got='ok'
            if not c.get('listing_digest') or n.listing_digest(cat,files)!=c['listing_digest']: got='listing-mismatch'
        except n.Public: got='public'
        except n.vi.Admission: got='admission'
        except n.vi.Credential: got='credential'
        except n.Content: got='content'
        except n.Codec: got='codec'
        if got!=c['expect']:
            fails.append((c['file'],got,c['expect'])); continue
        counts['semantic_pass']+=1
        if got=='ok':
            same=n.reencode_matches(data,pin,policy,pw,rc)
            if cat['compress']==1:
                counts['compressed_byte_exact' if same else 'compressed_alternate_encoding']+=1
            elif same: counts['raw_byte_exact']+=1
            else: fails.append((c['file'],'raw byte mismatch','byte exact'))
    print(json.dumps({'codec':v['codec'],'cases':len(v['cases']),'counts':counts,'failures':fails,'production_approval':False,'scope':'semantic interoperability; not cross-encoder byte identity'},indent=2)); return bool(fails)
if __name__=='__main__': sys.exit(replay(sys.argv[1]))
