#!/usr/bin/env python3
# usage: split_testlog.py <heading-prefix> <newfile-basename> <pointer-text> <title> <merge-sha> <lines-before> [post-section-file]
import sys
pre,newname,pointer,title,sha,before=sys.argv[1:7]
post=open(sys.argv[7],encoding='utf-8').read() if len(sys.argv)>7 else ''
p='docs/wasla-pro/14-test-log.md'
s=open(p,encoding='utf-8').read()
a=s.index(pre)
b=s.find('\n## ',a+3)
b=len(s) if b<0 else b+1
entry=s[a:b]
s=s[:a]+pointer+' في [`'+newname+'`]('+newname+').\n\n'+s[b:]
open(p,'w',encoding='utf-8').write(s)
hdr=f"# {title}\n\n> مُقسَّمٌ من [`14-test-log.md`](14-test-log.md) في 2026-12-18: دمجُ main `{sha}` في هذا الفرعِ أوصلَ السجلَّ إلى {before} سطرًا وسقفُ الوثيقةِ الجديدةِ 400 (`scripts/check-docs-budget.ts`).\n> نُقِلَ المدخلُ كما هوَ بلا تعديل.\n\n"
open('docs/wasla-pro/'+newname,'w',encoding='utf-8').write(hdr+entry.rstrip('\n')+'\n'+(('\n'+post) if post else ''))
print('moved',len(entry.splitlines()),'lines')
