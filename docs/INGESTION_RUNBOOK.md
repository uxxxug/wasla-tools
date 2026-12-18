# دليل استيعاب أداة — خطوة بخطوة

> كل خطوة تنتج دليلاً. لا تُنقل أداة إلى `available` قبل أن يوجد دليل `healthcheck` بحالة `verified`
> لبصمة الأثر نفسها التي راجعتها.

## ٠. قبل البدء

- اضبط `TOOL_PLANE_TOKEN` (رمز التحكّم) و`EVIDENCE_TOKEN` (رمز خطّ الاستيعاب، مختلف عن رمز التحكّم ورمز الـrunner) و`EVIDENCE_ISSUERS` (أسماء المُصدِرين مفصولة بفواصل) عند تشغيل الخدمة. أحدهما دون الآخر يمنع البدء. أدلّة الآلة (`source-identified`/`scan`/`install`/`healthcheck`/`execution`) تُقبل برمز خطّ الاستيعاب فقط، لا برمز التحكّم.
  كل طلب يحمل `authorization: Bearer <token>`؛ لا مسار بلا رمز.
- عيّن مصدر الحقيقة: المستودع الأصلي، الوسم أو الـcommit، وبصمة الأثر (`sha256:` أو `sha512-`).
- لا تُستوعب أداة بوسم متغيّر (`latest`, `main`). المحوّل يرفضها.
- سجّل الترخيص كما هو في المصدر، لا كما تكتبه صفحة README.

## ١. التسجيل (discovered)

```bash
curl -sS -X POST "$TOOL_PLANE/v1/tools" \
  -H "authorization: Bearer $TOOL_PLANE_TOKEN" \
  -H 'content-type: application/json' \
  --data-binary @tool.json
```

الرد يحمل `installPlan` (خطوات `fetch/verify/install/run/probe` بأوامرها وتوقّعاتها) و`isolation`
(تصنيف المخاطر وملف العزل). اقرأ `isolation.reasons` قبل أيّ شيء آخر: هي تفسير التصنيف.

## ٢. الفحص (scanning → accepted|rejected)

شغّل فاحص الترخيص والثغرات خارج مستوى التحكّم، ثم أرسل الدليل:

```bash
curl -sS -X POST "$TOOL_PLANE/v1/evidence" \
  -H "authorization: Bearer $EVIDENCE_TOKEN" -H 'content-type: application/json' \
  -d '{"kind":"scan","phase":"verified","subject":"acme/tool","artifactDigest":"sha256:…","issuer":"scanner:trivy","payload":{"license":"MIT","critical":0,"high":1}}'
```

ثم الانتقال:

```bash
curl -sS -X POST "$TOOL_PLANE/v1/tools/acme%2Ftool/transition" \
  -H "authorization: Bearer $TOOL_PLANE_TOKEN" -H "x-wasla-core-session: $CORE_SESSION" \
  -H 'content-type: application/json' \
  -d '{"to":"accepted","evidenceId":"ev-…"}'
```

مع Core (إلزامي في الإنتاج) الفاعل هو صاحب جلسة Core المُتحقَّق منها ويحتاج `tools.approve`؛ لا يُقرأ من الجسم.
`actor` في الجسم اختياري، وإن وُجد يجب أن يساوي `principal_id` وإلا `403 ACTOR_MISMATCH`.
بلا Core (تطوير فقط) يبقى `actor` في الجسم إلزامياً.

`scan.verdict = block` أو ترخيص غير متوافق ⇒ `rejected`، ويبقى السجلّ للتدقيق.

## ٣. التثبيت (installed)

نفّذ خطة `installPlan` في runner معزول. ثم أرسل دليل `install` بالبصمة **التي قِستها**، لا التي قرأتها:

```bash
curl -sS -X POST "$TOOL_PLANE/v1/evidence" \
  -H "authorization: Bearer $EVIDENCE_TOKEN" -H 'content-type: application/json' \
  -d '{"kind":"install","phase":"verified","subject":"acme/tool","artifactDigest":"sha256:…","issuer":"runner:r-1","payload":{"measuredBy":"sha256sum"}}'
```

اختلاف البصمة عن البيان ⇒ الرفض. لا تُعدّل البيان ليطابق؛ أعِد الفحص.

`issuer` يجب أن يكون من `EVIDENCE_ISSUERS` المعلنة عند تشغيل الخدمة؛ اسم مخترع يُرفض بـ`UNTRUSTED_EVIDENCE_ISSUER`.
و`operator` (الإيقاف/الحذف) يحتاج رمز التحكّم وفاعلاً في `OPERATORS` (مع Core: قائمة `principal_id`).

## ٤. الإتاحة (available)

بعد `probe` ناجح فعلاً:

```bash
curl -sS -X POST "$TOOL_PLANE/v1/evidence" \
  -H "authorization: Bearer $EVIDENCE_TOKEN" -H 'content-type: application/json' \
  -d '{"kind":"healthcheck","phase":"verified","subject":"acme/tool","artifactDigest":"sha256:…","issuer":"runner:r-1","payload":{"probe":"--version","stdout":"1.2.3"}}'
```

## ٥. التعطيل والإزالة

- `disabled`: دليل `operator` — يوقف الاستخدام مع إبقاء السجلّ.
- `removed`: دليل `operator` — نهائي لهذا السجلّ.

## ٦. التشغيل عبر المنسّق

```bash
curl -sS -X POST "$TOOL_PLANE/v1/plans" -H 'content-type: application/json' \
  -d '{"id":"t-1","goal":"استخراج نصّ","steps":[{"capability":"text.extract","input":{"text":"…"}}]}'
```

ثم `POST /v1/plans/<id>/runs`. النتيجة `verified` تعني: مخرج يطابق العقد + بصمة مطابقة + دليل مسجّل.
التشغيل يحتاج أيضاً جلسة Core للسائل في `x-wasla-core-session: Bearer <رمز جلسة Core>` (إلزامي في الإنتاج)، ويُفضَّل
`x-correlation-id` ليُتتبَّع التشغيل من سجلّ تدقيق Core إلى دليل التنفيذ.
أيّ شيء آخر (`failed`, `blocked`, `unresolved`) ليس نجاحاً ولا يُعرض كنجاح.

## ٧. ما لا يفعله هذا الدليل

- لا يثبت أن العزل يعمل على مضيف حقيقي: يحتاج runner فعلياً واختبارات هروب.
- لا يغطّي تحديثاً كاسراً: التحديث يحتاج سجلّ إصدار جديد وبصمة جديدة ودورة كاملة ثانية.
- لا يجيز تشغيل أداة برخصة copyleft في مسار يخدم مستخدمين قبل قرار مالك.
