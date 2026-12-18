#!/usr/bin/env python3
"""Resolve git conflict hunks by keeping ours then theirs (ledger files only)."""
import sys,re
for p in sys.argv[1:]:
    s=open(p,encoding='utf-8').read()
    out=[];state=None;ours=[];theirs=[]
    for line in s.splitlines(keepends=True):
        if line.startswith('<<<<<<< '): state='o';ours=[];theirs=[];continue
        if state=='o' and line.startswith('||||||| '): state='b';continue
        if state in('o','b') and line.startswith('=======') and line.strip()=='=======': state='t';continue
        if state=='t' and line.startswith('>>>>>>> '):
            o=''.join(ours); t=''.join(theirs)
            if not o.endswith('\n\n') and o: o=o if o.endswith('\n') else o+'\n'
            # ensure blank-line separation between blockquote entries
            if o and not o.endswith('\n\n'): o+='\n'
            out.append(o+t); state=None; continue
        if state=='o': ours.append(line)
        elif state=='t': theirs.append(line)
        elif state=='b': pass
        else: out.append(line)
    assert state is None, p
    open(p,'w',encoding='utf-8').write(''.join(out))
    print('resolved',p)
