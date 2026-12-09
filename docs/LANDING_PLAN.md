# خطة الإسكان في المستودعات (Landing Plan)

> الحالة اليوم: الحزمة تعمل وتُختبر داخل مساحة عمل الوكيل، ولم تُدفع إلى أيّ مستودع. الدفع يحتاج صلاحية كتابة
> على GitHub غير متاحة لهذا الوكيل (التفصيل في تقرير القبول §١٠). هذه الخطة تحدّد ما يُسكَن وأين، بالترتيب،
> دون أن تمسّ `waslah-move` أو أيّ بيئة إنتاج.

## م١ — عقد السجلّ في Core (أسبوع ١)

| الملف | المستودع | لماذا Core |
| --- | --- | --- |
| `contracts/tools/tool-manifest.v1.schema.json` | `wasla-core` | عقد مُعلَن قبل شيفرة (المبدأ ٣ في مرجع الملكية) |
| `contracts/tools/tool-record.v1.schema.json` | `wasla-core` | شكل السجلّ الذي يقرأه التدقيق |
| `contracts/events/core.tool.lifecycle_changed.v1.schema.json` | `wasla-core` | إشعار المنتجات بتغيّر حالة أداة، عبر الغلاف الموحّد |

**قاعدة:** لا شيفرة تنفيذ في Core. البوابة `doc-gate` تُفرض كما في أيّ عقد جديد، وصفّ في `ROADMAP.md`
مع `docs/<topic>.md` في الدفعة نفسها.

## م٢ — خدمة مستوى التحكّم (أسبوع ٢–٣)

مستودع جديد `uxxxug/wasla-tools` (لا يُنشأ إلا بموافقة المالك: إنشاء مستودع إجراء تنظيمي):

```
wasla-tools/
  src/contracts.ts  src/evidence.ts  src/registry.ts  src/policy.ts
  src/adapters/     src/orchestrator.ts  src/server.ts
  schemas/          tests/              docs/
```

يُنسخ من هذه الحزمة كما هو. يُضاف إليه:
- مُهيّئ قاعدة بيانات لمخزن السجلّ (Postgres، معاملة واحدة لكل انتقال) — الواجهة `ToolRegistry` لا تتغيّر.
- مُصدِّر أحداث إلى Outbox Core عبر عقد `core.tool.lifecycle_changed`.
- مصادقة عبر Core (principal + permission `tools.manage`) بدل `actor` النصّي.

## م٣ — الـrunner المعزول (أسبوع ٣–٤)

خدمة `wasla-tool-runner`، لكل نوع أداة مسار تنفيذ:
- OCI: `docker run` بلا socket، `--read-only`, `--pids-limit`, شبكة `none` أو allowlist.
- WASM: `wasmtime` بـpreopens محدّدة.
- CLI: `bubblewrap` بجذر للقراءة فقط ومساحة عمل واحدة.
- npm/PyPI: تثبيت بلا سكربتات وبتحقق hash إلزامي.

كل استجابة تحمل `measuredDigest`. الـrunner لا يكتب في السجلّ.

## م٤ — الفحص الآلي (أسبوع ٤)

مُنتِج `ScanReport`: `syft`/`trivy` للثغرات، `licensee` للترخيص، `npm audit`/`pip-audit` للتبعيات.
النتيجة تُوقَّع وتُرسل كدليل `scan`؛ لا يُقبل `accepted` بدونه.

## م٥ — الربط بالمنتجات (بعد م١–م٤)

كل منتج يطلب قدرة بعقدها: `text.extract`، `doc.parse`، `image.ocr` … ولا يذكر اسم أداة.
يمكن الأداة استبدالها دون لمس شيفرة المنتج.

## ما لا تدخله هذه الخطة

- لا أداة تُستوعب في Track Move أو Market أو Trust قبل م٤.
- لا استخدام لأداة copyleft في مسار يخدم مستخدمين قبل قرار مالك.
- لا نشر إنتاجي لمستوى التحكّم قبل قرار الاستضافة (D-7) ونسخ احتياطي مجرّب للسجلّ.
