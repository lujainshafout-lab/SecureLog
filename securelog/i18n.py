"""English and Arabic text for the report and the local web app."""

from __future__ import annotations

from typing import Any

from securelog.parser import ParsingError
from securelog.rules import SecurityAlert

LANGUAGES = ("ar", "en")

_EN: dict[str, Any] = {
    "report_title": "Login check result",
    "checked": "{total} login events checked: {normal} normal, {flagged} flagged by a rule.",
    "created": "Checked on {time} UTC",
    "skipped": "Lines that could not be read and were not checked: {n}. See “Unreadable lines” below.",
    "none_urgent": "No urgent alerts",
    "map_title": "Every login, hour by hour",
    "map_help": "Each row is a day and each square is one hour (UTC). Lighter squares had more logins. Red squares have an urgent alert; select one to read it.",
    "map_cut": "Only the last {n} days are drawn. All days were checked.",
    "map_cell": "{day} {hour}:00, {n} logins",
    "map_alert": "urgent alert",
    "urgent_h": "Act on these first",
    "why": "What happened",
    "todo": "What to do",
    "evidence": "Evidence",
    "status": "Status",
    "showing_urgent": "Showing {n} of {total}, most severe first. The full list is in the alerts file.",
    "review_h": "Review when you have time",
    "minor_h": "Lower-priority alerts",
    "col_account": "Account",
    "col_reason": "Reason",
    "col_severity": "Severity",
    "col_times": "Times",
    "col_last": "Last seen (UTC)",
    "col_failed": "Failed logins",
    "showing_rows": "Showing {n} of {total} rows. The full list is in the alerts file.",
    "nothing": "None.",
    "model_h": "Unusual activity found by the model",
    "model_off": "not run",
    "model_missing": "The model file was missing, so only the rules were used.",
    "model_help": "Rare patterns that no rule matched. Rare does not mean malicious; a single mistyped password can appear here.",
    "model_cut": "Showing the {n} most unusual of {total} accounts.",
    "model_none": "None beyond what the rules already found.",
    "bad_h": "Unreadable lines",
    "col_line": "Line",
    "col_field": "Field",
    "col_value": "Value",
    "col_problem": "Problem",
    "bad_cut": "Showing the first {n} of {total} problems.",
    "eval_h": "Detection accuracy on labelled test data",
    "eval_help": "Measured on made-up practice data. Results on real logs will differ.",
    "eval_cols": ["Method", "Caught", "Missed", "False alarms", "Precision", "Recall", "F1-Score"],
    "local": "Checked on this computer. No log data was sent anywhere.",
    "download": "Download alerts (CSV)",
    "nav_check": "Check a file",
    "nav_guide": "How it works",
    "nav_tools": "Tools",
    "download_log": "Download this log (CSV)",
    "truth_h": "Did it catch the planted attacks?",
    "truth_help": "This is a practice log, so the attacks inside it are known.",
    "truth_cols": ["Planted attack", "Attack logins", "Caught", "Missed"],
    "truth_false": "Urgent alerts with no attack behind them: {n}",
    "scenarios": {
        "brute_force": "Brute Force",
        "password_spraying": "Password Spraying",
        "impossible_travel": "Impossible Travel",
        "success_after_failures": "Successful Login After Failures",
    },
    "tools_title": "Tools",
    "tools_lead": "Try SecureLog on new attacks, teach it your own logins, and check that every part works.",
    "practice_h": "Create a new practice log",
    "practice_text": "Creates random logins with four kinds of attack hidden inside, checks them, and shows what was caught and what was missed. Every run is different.",
    "practice_days": "Days",
    "practice_accounts": "Accounts",
    "practice_btn": "Create and check",
    "practice_busy": "Creating and checking the log.",
    "train_h": "Teach the model your own logins",
    "train_text": "Choose a log that covers at least 10 days of ordinary work. The model learns what is usual for you and uses it in every later check. The rules do not change.",
    "train_btn": "Choose a log to learn from",
    "train_busy": "Learning. This can take a minute.",
    "train_done": "Done. The model learned from {logins} logins over {days} days and is now in use.",
    "train_original": "In use now: the original model, trained on practice data.",
    "train_custom": "In use now: your own model.",
    "train_none": "There is no model yet. Only the rules are used until you train one.",
    "train_reset": "Go back to the original model",
    "train_reset_done": "The original model is in use again.",
    "test_h": "Check that SecureLog works",
    "test_text": "Runs all of the project's automatic tests (the test_ files). They check the program itself, not your log.",
    "test_btn": "Run all tests",
    "test_busy": "Running. {done} of {total} parts finished.",
    "test_ok": "Everything works: {n} tests passed.",
    "test_bad": "{n} tests failed. The details are in the SecureLog window.",
    "test_states": {"waiting": "Waiting", "passed": "{n} passed", "failed": "Failed"},
    "test_names": {
        "test_cli": "Command line",
        "test_detection_and_report_fixes": "Attack detection and alerts",
        "test_evaluation": "Accuracy measurement",
        "test_features_and_rules": "Login patterns and rules",
        "test_generator": "Practice log generator",
        "test_model": "Model",
        "test_parser": "Reading files",
        "test_project_setup": "Project setup",
        "test_report": "Result page",
        "test_security_and_edge_cases": "Protection and unusual files",
        "test_toolbox": "Tools",
        "test_web": "Website",
    },
    "home_title": "Find the break-in attempts in your login log",
    "home_lead": "Choose a file of login records. You get a short list of what looks like an attack, why, and what to do about it.",
    "choose": "Choose a CSV file",
    "drop": "or drop it here, up to 50 MB",
    "checking": "Checking the file. Large files can take a minute.",
    "privacy": "The file stays on this computer. The temporary copy is deleted as soon as the check ends.",
    "example_h": "What a result looks like",
    "example_text": "This is practice data: {total} logins over 14 days. Only {urgent} alerts are urgent.",
    "example_btn": "Open the example result",
    "format_h": "What the file needs",
    "format_text": "A CSV file whose first line has these six column names:",
    "format_btn": "Download a sample file",
    "format_rows": [
        ("event_id", "A different value on every line", "EVT-000001"),
        ("timestamp_utc", "Date and time in UTC", "2026-01-01T08:30:00Z"),
        ("account", "User name, without spaces", "user_026"),
        ("source_ip", "Address the login came from", "192.0.2.10"),
        ("country", "Two-letter country code", "SA"),
        ("outcome", "SUCCESS or FAILED", "SUCCESS"),
    ],
    "format_cols": ["Column", "Meaning", "Example"],
    "guide_title": "How SecureLog works",
    "guide_lead": "It reads a list of logins, looks for patterns that attackers leave behind, and puts the most dangerous first.",
    "minute_h": "Explain it in one minute",
    "minute": [
        "Every system keeps a record of who logged in, when, and from where. Nobody has time to read thousands of lines.",
        "SecureLog reads them all and looks for known attack patterns, such as many wrong passwords followed by a correct one.",
        "It then shows a short list: which account, what happened, and what to do now.",
        "It runs entirely on one computer, so sensitive logs never leave it.",
    ],
    "steps_h": "How to use it",
    "steps": [
        ("Choose the file", "Export the login log as CSV and choose it on the first page."),
        ("Look at the map", "Red squares are hours with an urgent alert. Select one to read it."),
        ("Start from the top", "Open each alert, read what happened, and follow “What to do”."),
        ("Confirm before acting", "“Needs review” means ask the account owner first."),
    ],
    "attacks_h": "What it looks for",
    "attacks": [
        ("Successful Login After Failures", "CRITICAL", "Five or more wrong passwords, then a correct one within 10 minutes. The attacker may already be in.", "Someone tries key after key until the door opens."),
        ("Brute Force", "HIGH", "Ten or more failed logins to one account within 10 minutes.", "Someone keeps trying keys on the same door."),
        ("Password Spraying", "HIGH", "One address fails on five or more accounts within 10 minutes.", "Someone tries one key on every door in the building."),
        ("Impossible Travel", "HIGH", "Successful logins to one account from two countries less than an hour apart.", "The same person enters in Riyadh and in Tokyo within the hour."),
        ("Multiple Source IPs", "MEDIUM", "One account used from three or more addresses within 10 minutes.", "One badge used at three gates at once."),
        ("Unusual Login Hours", "LOW", "A login outside 7:00–19:00 in the country it came from.", "Someone enters the office at 3 a.m. It may just be overtime."),
    ],
    "model_guide_h": "And the AI part?",
    "model_guide": "Besides the rules, a small model (Isolation Forest) learns what ordinary logins look like and points out rare ones. On the practice data it mostly reacts to failed logins, so treat its list as a hint and not as proof.",
    "limits_h": "What it cannot do",
    "limits": [
        "It does not block anyone. It tells you what to check.",
        "A VPN can look like impossible travel, and a shared office address can look like password spraying.",
        "It checks a file you give it. It does not watch your systems live.",
        "Its accuracy was measured on made-up data, so try it on your own logs before relying on it.",
    ],
    "errors": {
        "empty": "The file is empty. Export the log again and choose the new file.",
        "columns": "These columns are missing from the first line: {detail}. Add them, or start from the sample file.",
        "too_big": "The file is larger than 50 MB. Split it by date and check each part.",
        "not_csv": "This is not a readable CSV file. In Excel, use “Save as” and pick “CSV UTF-8”.",
        "no_rows": "None of the lines could be read. First problem: line {line}, {detail}",
        "no_data": "The file has column names but no logins under them.",
        "gone": "This result is no longer available. Check the file again.",
        "failed": "The check stopped unexpectedly. The details are in the SecureLog window.",
        "bad_numbers": "Choose 5 to 30 days and 20 to 200 accounts.",
        "train_short": "This log is too small to learn from. It needs at least 10 days of logins, with activity through the whole period.",
        "train_uniform": "The logins in this file are too alike to learn what is unusual. Try a longer log or one with more accounts.",
        "no_tests": "The tests folder is missing, so the tests cannot run.",
        "offline": "SecureLog is not running. Start it again, then retry.",
    },
    "severity": {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"},
}

_AR: dict[str, Any] = {
    "report_title": "نتيجة فحص الدخول",
    "checked": "عدد عمليات الدخول المفحوصة {total}: منها {normal} طبيعية، و{flagged} أشارت إليها القواعد.",
    "created": "وقت الفحص {time} UTC",
    "skipped": "أسطر لم تُقرأ ولم تُفحص: {n}. التفاصيل في «أسطر غير مقروءة» بالأسفل.",
    "none_urgent": "لا توجد تنبيهات عاجلة",
    "map_title": "كل عمليات الدخول، ساعة بساعة",
    "map_help": "كل صف يوم، وكل مربع ساعة واحدة (بتوقيت UTC). كلما كان المربع أفتح زاد عدد مرات الدخول. المربع الأحمر فيه تنبيه عاجل، اضغط عليه لقراءته.",
    "map_cut": "الخريطة تعرض آخر {n} يومًا فقط، لكن الفحص شمل كل الأيام.",
    "map_cell": "{day} الساعة {hour}:00، عدد مرات الدخول {n}",
    "map_alert": "تنبيه عاجل",
    "urgent_h": "ابدأ بهذه",
    "why": "ماذا حدث",
    "todo": "ماذا تفعل",
    "evidence": "الأدلة",
    "status": "الحالة",
    "showing_urgent": "المعروض {n} من {total}، والأخطر أولًا. القائمة الكاملة في ملف التنبيهات.",
    "review_h": "راجعها عندما يتوفر لك وقت",
    "minor_h": "تنبيهات أقل أهمية",
    "col_account": "الحساب",
    "col_reason": "السبب",
    "col_severity": "الخطورة",
    "col_times": "المرات",
    "col_last": "آخر مرة (UTC)",
    "col_failed": "محاولات فاشلة",
    "showing_rows": "المعروض {n} من {total} صف. القائمة الكاملة في ملف التنبيهات.",
    "nothing": "لا يوجد.",
    "model_h": "نشاط غير معتاد وجده الموديل",
    "model_off": "لم يعمل",
    "model_missing": "ملف الموديل غير موجود، لذلك استُخدمت القواعد فقط.",
    "model_help": "أنماط نادرة لم تنطبق عليها أي قاعدة. النادر ليس بالضرورة خطرًا، فقد تظهر هنا كلمة مرور كُتبت خطأً مرة واحدة.",
    "model_cut": "المعروض أكثر {n} حسابات غرابة من أصل {total}.",
    "model_none": "لا شيء غير ما وجدته القواعد.",
    "bad_h": "أسطر غير مقروءة",
    "col_line": "السطر",
    "col_field": "الحقل",
    "col_value": "القيمة",
    "col_problem": "المشكلة",
    "bad_cut": "المعروض أول {n} من {total} مشكلة.",
    "eval_h": "دقة الكشف على بيانات اختبار معروفة النتيجة",
    "eval_help": "قيست على بيانات تدريبية مصطنعة، وستختلف النتائج على السجلات الحقيقية.",
    "eval_cols": ["الطريقة", "اكتُشف", "فات", "إنذار كاذب", "Precision", "Recall", "F1"],
    "local": "تم الفحص على هذا الجهاز، ولم تُرسل أي بيانات إلى أي مكان.",
    "download": "تنزيل التنبيهات (CSV)",
    "nav_check": "فحص ملف",
    "nav_guide": "كيف يعمل",
    "nav_tools": "الأدوات",
    "download_log": "تنزيل هذا السجل (CSV)",
    "truth_h": "هل اكتشف الهجمات المزروعة؟",
    "truth_help": "هذا سجل تدريبي، لذلك الهجمات الموجودة فيه معروفة مسبقًا.",
    "truth_cols": ["الهجوم المزروع", "عمليات الهجوم", "اكتُشف", "فات"],
    "truth_false": "تنبيهات عاجلة ليس وراءها هجوم: {n}",
    "scenarios": {
        "brute_force": "تخمين كلمة المرور",
        "password_spraying": "رشّ كلمات المرور",
        "impossible_travel": "سفر مستحيل",
        "success_after_failures": "دخول ناجح بعد محاولات فاشلة",
    },
    "tools_title": "الأدوات",
    "tools_lead": "جرّب SecureLog على هجمات جديدة، وعلّمه شكل الدخول المعتاد عندك، وتأكد أن كل أجزائه تعمل.",
    "practice_h": "أنشئ سجلًا تدريبيًا جديدًا",
    "practice_text": "ينشئ عمليات دخول عشوائية مخبأ فيها أربعة أنواع من الهجمات، ثم يفحصها ويعرض ما اكتُشف وما فات. كل مرة تختلف عن الأخرى.",
    "practice_days": "عدد الأيام",
    "practice_accounts": "عدد الحسابات",
    "practice_btn": "أنشئ وافحص",
    "practice_busy": "جارٍ إنشاء السجل وفحصه.",
    "train_h": "علّم الموديل على سجلك",
    "train_text": "اختر سجلًا يغطي 10 أيام على الأقل من العمل المعتاد. يتعلم الموديل ما هو طبيعي عندك ويستخدمه في كل فحص لاحق. القواعد لا تتغير.",
    "train_btn": "اختر سجلًا ليتعلم منه",
    "train_busy": "جارٍ التعلّم. قد يحتاج دقيقة.",
    "train_done": "تم. تعلّم الموديل من {logins} عملية دخول خلال {days} يومًا، وهو المستخدم الآن.",
    "train_original": "المستخدم الآن: الموديل الأصلي المدرّب على بيانات تدريبية.",
    "train_custom": "المستخدم الآن: الموديل الخاص بك.",
    "train_none": "لا يوجد موديل بعد. تُستخدم القواعد فقط إلى أن تدرّب واحدًا.",
    "train_reset": "ارجع إلى الموديل الأصلي",
    "train_reset_done": "عاد الموديل الأصلي إلى العمل.",
    "test_h": "تأكد أن SecureLog يعمل",
    "test_text": "يشغّل كل الاختبارات الآلية في المشروع (ملفات test_). هي تفحص البرنامج نفسه، لا سجلك.",
    "test_btn": "شغّل كل الاختبارات",
    "test_busy": "جارٍ التشغيل. انتهى {done} من {total} أجزاء.",
    "test_ok": "كل شيء يعمل. عدد الاختبارات الناجحة: {n}.",
    "test_bad": "عدد الاختبارات الفاشلة: {n}. التفاصيل في نافذة SecureLog.",
    "test_states": {"waiting": "بالانتظار", "passed": "نجح {n}", "failed": "فشل"},
    "test_names": {
        "test_cli": "سطر الأوامر",
        "test_detection_and_report_fixes": "كشف الهجمات والتنبيهات",
        "test_evaluation": "قياس الدقة",
        "test_features_and_rules": "أنماط الدخول والقواعد",
        "test_generator": "مولّد السجلات التدريبية",
        "test_model": "الموديل",
        "test_parser": "قراءة الملفات",
        "test_project_setup": "تجهيز المشروع",
        "test_report": "صفحة النتيجة",
        "test_security_and_edge_cases": "الحماية والملفات الغريبة",
        "test_toolbox": "الأدوات",
        "test_web": "الموقع",
    },
    "home_title": "اكتشف محاولات الاختراق في سجل الدخول",
    "home_lead": "اختر ملف سجل الدخول، وستحصل على قائمة قصيرة بما يشبه الهجوم: ماذا حدث، ولماذا، وماذا تفعل.",
    "choose": "اختر ملف CSV",
    "drop": "أو اسحبه إلى هنا، حتى 50 ميغابايت",
    "checking": "جارٍ فحص الملف. الملفات الكبيرة قد تحتاج دقيقة.",
    "privacy": "الملف يبقى على هذا الجهاز، والنسخة المؤقتة تُحذف فور انتهاء الفحص.",
    "example_h": "هكذا تبدو النتيجة",
    "example_text": "هذه بيانات تدريبية: {total} عملية دخول خلال 14 يومًا، والعاجل منها {urgent} فقط.",
    "example_btn": "افتح نتيجة المثال",
    "format_h": "ما الذي يحتاجه الملف",
    "format_text": "ملف CSV سطره الأول يحتوي على أسماء الأعمدة الستة هذه:",
    "format_btn": "تنزيل ملف نموذجي",
    "format_rows": [
        ("event_id", "قيمة مختلفة في كل سطر", "EVT-000001"),
        ("timestamp_utc", "التاريخ والوقت بتوقيت UTC", "2026-01-01T08:30:00Z"),
        ("account", "اسم المستخدم بدون مسافات", "user_026"),
        ("source_ip", "العنوان الذي جاء منه الدخول", "192.0.2.10"),
        ("country", "رمز الدولة من حرفين", "SA"),
        ("outcome", "SUCCESS للناجح أو FAILED للفاشل", "SUCCESS"),
    ],
    "format_cols": ["العمود", "المعنى", "مثال"],
    "guide_title": "كيف يعمل SecureLog",
    "guide_lead": "يقرأ قائمة عمليات الدخول، ويبحث عن الآثار التي يتركها المهاجمون، ثم يضع الأخطر أولًا.",
    "minute_h": "اشرحه في دقيقة",
    "minute": [
        "كل نظام يحتفظ بسجل: من دخل، ومتى، ومن أين. ولا أحد لديه وقت لقراءة آلاف الأسطر.",
        "SecureLog يقرؤها كلها ويبحث عن أنماط هجوم معروفة، مثل كلمات مرور خاطئة كثيرة تليها كلمة صحيحة.",
        "ثم يعرض قائمة قصيرة: أي حساب، وماذا حدث، وماذا تفعل الآن.",
        "ويعمل بالكامل على جهاز واحد، فلا تخرج السجلات الحساسة منه.",
    ],
    "steps_h": "طريقة الاستخدام",
    "steps": [
        ("اختر الملف", "صدّر سجل الدخول بصيغة CSV واختره من الصفحة الأولى."),
        ("انظر إلى الخريطة", "المربعات الحمراء ساعات فيها تنبيه عاجل. اضغط على أحدها لقراءته."),
        ("ابدأ من الأعلى", "افتح كل تنبيه، واقرأ ما حدث، ثم اتبع «ماذا تفعل»."),
        ("تأكد قبل أن تتصرف", "«يحتاج مراجعة» تعني: اسأل صاحب الحساب أولًا."),
    ],
    "attacks_h": "عمّ يبحث",
    "attacks": [
        ("Successful Login After Failures", "CRITICAL", "خمس كلمات مرور خاطئة أو أكثر ثم كلمة صحيحة خلال 10 دقائق. قد يكون المهاجم في الداخل الآن.", "شخص يجرّب مفتاحًا بعد مفتاح حتى ينفتح الباب."),
        ("Brute Force", "HIGH", "عشر محاولات فاشلة أو أكثر على حساب واحد خلال 10 دقائق.", "شخص يواصل تجربة المفاتيح على الباب نفسه."),
        ("Password Spraying", "HIGH", "عنوان واحد يفشل في الدخول إلى خمسة حسابات أو أكثر خلال 10 دقائق.", "شخص يجرّب مفتاحًا واحدًا على كل أبواب المبنى."),
        ("Impossible Travel", "HIGH", "دخول ناجح إلى الحساب نفسه من دولتين بفارق أقل من ساعة.", "الشخص نفسه يدخل من الرياض ومن طوكيو خلال ساعة."),
        ("Multiple Source IPs", "MEDIUM", "حساب واحد يُستخدم من ثلاثة عناوين أو أكثر خلال 10 دقائق.", "بطاقة واحدة تُستخدم على ثلاث بوابات في الوقت نفسه."),
        ("Unusual Login Hours", "LOW", "دخول خارج الساعات 7:00–19:00 بتوقيت الدولة التي جاء منها.", "شخص يدخل المكتب الساعة 3 فجرًا. قد يكون عملًا إضافيًا فقط."),
    ],
    "model_guide_h": "وأين الذكاء الاصطناعي؟",
    "model_guide": "إلى جانب القواعد، يتعلم موديل صغير (Isolation Forest) شكل الدخول المعتاد ويشير إلى النادر منه. على البيانات التدريبية يتفاعل غالبًا مع المحاولات الفاشلة، لذلك اعتبر قائمته تلميحًا لا دليلًا.",
    "limits_h": "ما الذي لا يفعله",
    "limits": [
        "لا يمنع أحدًا من الدخول، بل يخبرك بما يجب فحصه.",
        "قد يظهر الـVPN كأنه سفر مستحيل، وقد يظهر عنوان مكتب مشترك كأنه رشّ كلمات مرور.",
        "يفحص ملفًا تعطيه له، ولا يراقب أنظمتك مباشرة.",
        "قيست دقته على بيانات مصطنعة، فجرّبه على سجلاتك قبل الاعتماد عليه.",
    ],
    "errors": {
        "empty": "الملف فارغ. صدّر السجل مرة أخرى واختر الملف الجديد.",
        "columns": "هذه الأعمدة غير موجودة في السطر الأول: {detail}. أضفها، أو ابدأ من الملف النموذجي.",
        "too_big": "الملف أكبر من 50 ميغابايت. قسّمه حسب التاريخ وافحص كل جزء.",
        "not_csv": "هذا ليس ملف CSV مقروءًا. في Excel استخدم «حفظ باسم» واختر «CSV UTF-8».",
        "no_rows": "لم يُقرأ أي سطر. أول مشكلة في السطر {line}: {detail}",
        "no_data": "الملف فيه أسماء الأعمدة، لكن لا توجد تحتها أي عمليات دخول.",
        "gone": "هذه النتيجة لم تعد متاحة. افحص الملف مرة أخرى.",
        "failed": "توقف الفحص بشكل غير متوقع. التفاصيل في نافذة SecureLog.",
        "bad_numbers": "اختر من 5 إلى 30 يومًا، ومن 20 إلى 200 حساب.",
        "train_short": "هذا السجل أصغر من أن يتعلم منه. يحتاج إلى 10 أيام على الأقل، مع عمليات دخول طوال الفترة.",
        "train_uniform": "عمليات الدخول في هذا الملف متشابهة جدًا، فلا يمكن تعلّم غير المعتاد منها. جرّب سجلًا أطول أو فيه حسابات أكثر.",
        "no_tests": "مجلد الاختبارات غير موجود، لذلك لا يمكن تشغيلها.",
        "offline": "SecureLog لا يعمل الآن. شغّله ثم أعد المحاولة.",
    },
    "severity": {"CRITICAL": "حرج", "HIGH": "عالٍ", "MEDIUM": "متوسط", "LOW": "منخفض"},
}

TEXT = {"en": _EN, "ar": _AR}

_AR_RULES = {
    "Successful Login After Failures": "دخول ناجح بعد محاولات فاشلة",
    "Brute Force": "تخمين كلمة المرور",
    "Password Spraying": "رشّ كلمات المرور",
    "Impossible Travel": "سفر مستحيل",
    "Multiple Source IPs": "عناوين متعددة",
    "Unusual Login Hours": "دخول خارج الدوام",
}
_AR_STATUS = {"Confirmed Threat": "تهديد مؤكد", "Needs Review": "يحتاج مراجعة"}

# (explanation, recommended action); filled from the alert's evidence.
_AR_ALERTS = {
    "Successful Login After Failures": (
        "نجح الدخول إلى الحساب {account} بعد محاولات فاشلة عددها {failures_count} خلال 10 دقائق.",
        "أنهِ الجلسات المفتوحة فورًا، وغيّر كلمة المرور، وفعّل التحقق بخطوتين.",
    ),
    "Brute Force": (
        "تعرّض الحساب {account} لمحاولات دخول فاشلة عددها {failures_count} خلال 10 دقائق.",
        "أوقف الحساب مؤقتًا أو حدّ من المحاولات، واحظر العنوان المهاجم، وتواصل مع صاحب الحساب.",
    ),
    "Password Spraying": (
        "العنوان {source_ip} فشل في الدخول إلى حسابات مختلفة عددها {targeted_accounts} خلال فترة قصيرة.",
        "احظر العنوان إلا إذا كان عنوان مكتب مشترك أو VPN معروفًا، ثم تأكد أنه لم ينجح في دخول أي من هذه الحسابات.",
    ),
    "Impossible Travel": (
        "نجح الدخول إلى الحساب {account} من دول مختلفة ({countries}) بفارق أقل من {window_minutes} دقيقة.",
        "اسأل صاحب الحساب عن السفر أو استخدام VPN. إن لم يؤكد، فأنهِ الجلسات وغيّر كلمة المرور.",
    ),
}
_AR_EVIDENCE = {
    "failures_count": "محاولات فاشلة",
    "successes_count": "محاولات ناجحة",
    "threshold": "حد التنبيه",
    "distinct_source_ips": "عدد العناوين",
    "source_ip": "العنوان",
    "source_ips": "العناوين",
    "targeted_accounts": "الحسابات المستهدفة",
    "accounts": "الحسابات",
    "countries": "الدول",
    "window_minutes": "الفترة بالدقائق",
}
_AR_FIELD_PROBLEMS = {
    "event_id": "رقم الحدث فارغ أو فيه مسافات.",
    "timestamp_utc": "التاريخ غير مفهوم. الصيغة المطلوبة \u20662026-01-01T08:30:00Z\u2069.",
    "account": "اسم الحساب فارغ أو فيه مسافات.",
    "source_ip": "عنوان IP غير صحيح.",
    "country": "رمز الدولة يجب أن يكون حرفين كبيرين مثل SA.",
    "outcome": "النتيجة يجب أن تكون SUCCESS أو FAILED.",
    "row": "عدد الأعمدة في السطر غير صحيح.",
}


def rule_name(rule: str, lang: str) -> str:
    """Return the display name of a rule."""
    return _AR_RULES.get(rule, rule) if lang == "ar" else rule


def headline(urgent: int, lang: str) -> str:
    """Return the result headline with correct grammar for the count."""
    if urgent == 0:
        return TEXT[lang]["none_urgent"]
    if lang == "en":
        return "1 alert needs attention now" if urgent == 1 else f"{urgent} alerts need attention now"
    if urgent == 1:
        return "تنبيه واحد يحتاج تدخّلك الآن"
    if urgent == 2:
        return "تنبيهان يحتاجان تدخّلك الآن"
    rest = urgent % 100
    noun = "تنبيهات" if 3 <= rest <= 10 else "تنبيهًا" if rest >= 11 else "تنبيه"
    return f"{urgent} {noun} تحتاج تدخّلك الآن"


def _plain(value: Any) -> str:
    return ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)


def alert_text(alert: SecurityAlert, lang: str) -> dict[str, Any]:
    """Return an alert's wording in the chosen language."""
    evidence = {key: _plain(value) for key, value in alert.evidence.items()}
    explanation, action = alert.explanation, alert.recommended_action
    account, status = alert.account, alert.status
    labels: dict[str, str] = {}
    if lang == "ar":
        labels = _AR_EVIDENCE
        status = _AR_STATUS.get(status, status)
        if alert.rule_name in _AR_ALERTS:
            template, action = _AR_ALERTS[alert.rule_name]
            explanation = template.format(**{**evidence, "account": account})
        if alert.rule_name == "Password Spraying":
            count = int(evidence["targeted_accounts"])
            account = f"{count} {'حسابات' if 3 <= count % 100 <= 10 else 'حساب'}"
    return {
        "account": account,
        "rule_name": rule_name(alert.rule_name, lang),
        "status": status,
        "explanation": explanation,
        "recommended_action": action,
        "evidence": [
            (labels.get(key, key.replace("_", " ")), value) for key, value in evidence.items()
        ],
    }


def problem_text(error: ParsingError, lang: str) -> str:
    """Describe a parsing problem in the chosen language."""
    if lang == "en":
        return error.message
    if error.message.startswith("Duplicate"):
        return "رقم الحدث مكرر."
    return _AR_FIELD_PROBLEMS.get(error.field, error.message)
