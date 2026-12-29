"""Every configuration issue Haris reports, with its Arabic explanation."""

from __future__ import annotations

from typing import NamedTuple


class Issue(NamedTuple):
    severity: str
    title_en: str
    title_ar: str
    why_ar: str
    fix_ar: str
    refs: tuple[str, ...] = ()


_CWE = "https://cwe.mitre.org/data/definitions/{}.html"


def cwe(number: int) -> str:
    return _CWE.format(number)


CATALOG: dict[str, Issue] = {
    # Open services
    "REDIS-OPEN": Issue(
        "critical", "Redis accepts commands without a password", "Redis مفتوح من غير كلمة سر",
        "أي حد على الشبكة يقدر يقرا البيانات ويمسحها، وفي حالات كتير يوصل للتحكم في السيرفر نفسه.",
        "اربط Redis على 127.0.0.1 بالإعداد bind، وفعّل protected-mode، وحط كلمة سر قوية بـ requirepass أو ACL، واقفل المنفذ في الجدار الناري.",
        (cwe(306), "https://redis.io/docs/latest/operate/oss_and_stack/management/security/")),
    "MONGO-OPEN": Issue(
        "critical", "MongoDB lists databases without a login", "MongoDB مفتوح من غير تسجيل دخول",
        "أي حد على الشبكة يقدر يشوف قواعد البيانات وينسخها أو يمسحها ويطلب فدية.",
        "فعّل security.authorization، واعمل مستخدم لكل تطبيق بأقل صلاحيات، وخلّي bindIp على العناوين المطلوبة بس.", (cwe(306),)),
    "ELASTIC-OPEN": Issue(
        "critical", "Elasticsearch answers without a login", "Elasticsearch مفتوح من غير تسجيل دخول",
        "الفهارس كلها غالبًا متاحة للقراءة والمسح لأي حد يوصل للمنفذ.",
        "فعّل xpack.security.enabled وحط مستخدمين وكلمات سر، واربط network.host بعنوان داخلي بس.", (cwe(306),)),
    "DOCKER-OPEN": Issue(
        "critical", "Docker API is exposed without authentication", "Docker API مكشوف من غير حماية",
        "اللي يوصل للـ API ده يقدر يشغّل container بصلاحيات كاملة، يعني تحكم كامل في السيرفر.",
        "شيل ‎-H tcp://0.0.0.0:2375 من إعدادات Docker واستخدم الـ socket المحلي أو SSH. لو لازم شبكة، استخدم TLS بشهادات للعميل على 2376.",
        (cwe(306), "https://docs.docker.com/engine/security/protect-access/")),
    "MEMCACHED-OPEN": Issue(
        "high", "Memcached is open to the network", "Memcached مفتوح على الشبكة",
        "البيانات المؤقتة، وممكن يكون فيها جلسات مستخدمين، متاحة للقراءة والتعديل.",
        "شغّله بـ ‎-l 127.0.0.1 وعطّل UDP بـ ‎-U 0، واقفل المنفذ 11211 في الجدار الناري.", (cwe(306),)),
    "MQTT-OPEN": Issue(
        "high", "MQTT broker accepts anonymous clients", "وسيط MQTT بيقبل أي جهاز من غير هوية",
        "أي حد يقدر يتابع رسايل الأجهزة الذكية ويبعت أوامر ليها.",
        "في Mosquitto حط allow_anonymous false مع password_file، واستخدم TLS على 8883.", (cwe(306),)),
    "SNMP-PUBLIC": Issue(
        "high", "SNMP answers to the default community 'public'", "SNMP شغّال بالكلمة الافتراضية public",
        "الكلمة دي معروفة للكل، وبتكشف تفاصيل الجهاز والشبكة والبرامج.",
        "اقفل SNMP لو مش مستخدم. لو محتاجه، استخدم SNMPv3 بتشفير، وغيّر الـ community، واسمح لجهاز المراقبة بس.", (cwe(1392),)),
    "VNC-OPEN": Issue(
        "critical", "VNC allows access without a password", "VNC بيفتح الشاشة من غير كلمة سر",
        "أي حد على الشبكة يقدر يشوف الشاشة ويتحكم في الماوس والكيبورد.",
        "حط كلمة سر قوية فورًا، وخلّي VNC يسمع على 127.0.0.1 وادخل عليه من خلال SSH أو VPN.", (cwe(306),)),
    "FTP-ANON": Issue(
        "high", "FTP allows anonymous login", "FTP بيقبل دخول مجهول",
        "أي حد يقدر يدخل من غير حساب ويشوف الملفات، ولو الكتابة مسموحة يقدر يرفع ملفات خبيثة.",
        "في vsftpd حط anonymous_enable=NO، ولو محتاج نقل ملفات استخدم SFTP.", (cwe(306),)),
    # Clear text and remote access
    "TELNET": Issue(
        "high", "Telnet is enabled", "Telnet شغّال",
        "كل حاجة بتتبعت من غير تشفير، ومنها اسم المستخدم وكلمة السر، وأي حد على نفس الشبكة ممكن يلقطها.",
        "عطّل Telnet واستخدم SSH. لو الجهاز راوتر أو كاميرا، اقفله من لوحة التحكم وحدّث الـ firmware.", (cwe(319),)),
    "FTP-PLAIN": Issue(
        "medium", "FTP is enabled without mandatory encryption", "FTP شغّال",
        "FTP العادي بيبعت كلمات السر والملفات من غير تشفير.",
        "استبدله بـ SFTP، أو خلّي FTPS إجباري في إعدادات السيرفر.", (cwe(319),)),
    "RDP-NO-NLA": Issue(
        "high", "RDP does not require Network Level Authentication", "RDP شغّال من غير NLA",
        "السيرفر بيفتح جلسة قبل ما يتأكد من هوية المستخدم، وده بيوسّع فرص الهجوم على ثغرات RDP.",
        "فعّل خيار Allow connections only from computers running Remote Desktop with Network Level Authentication، وخلّي الدخول من خلال VPN.", (cwe(287),)),
    "RDP-EXPOSED": Issue(
        "low", "RDP is reachable from the network", "RDP متاح على الشبكة",
        "سطح المكتب البعيد هدف مشهور لتخمين كلمات السر وهجمات الفدية.",
        "اسمح لأجهزة الإدارة بس في الجدار الناري، وفعّل قفل الحساب بعد محاولات غلط، واستخدم تحقق بخطوتين."),
    "VNC-EXPOSED": Issue(
        "medium", "VNC is reachable from the network", "VNC متاح على الشبكة",
        "أغلب نسخ VNC تشفيرها ضعيف أو مفيش تشفير خالص.",
        "خلّيه يسمع محليًا بس واستخدمه من خلال SSH أو VPN.", (cwe(319),)),
    "DB-EXPOSED": Issue(
        "medium", "Database port is reachable from the network", "قاعدة البيانات متاحة على الشبكة",
        "قاعدة البيانات المفروض يوصلها سيرفر التطبيق بس. فتحها للكل بيسمح بتخمين كلمات السر واستغلال أي ثغرة فيها.",
        "اربطها على 127.0.0.1 أو عنوان داخلي، واسمح في الجدار الناري لسيرفر التطبيق بس.", (cwe(668),)),
    "PG-NO-TLS": Issue(
        "medium", "PostgreSQL does not support TLS", "PostgreSQL من غير تشفير",
        "الاستعلامات والنتايج بتعدي على الشبكة مكشوفة.",
        "فعّل ssl = on بشهادة صالحة، واستخدم hostssl مع scram-sha-256 في pg_hba.conf.", (cwe(319),)),
    # SMB
    "SMB1": Issue(
        "high", "SMBv1 is enabled", "SMBv1 القديم شغّال",
        "بروتوكول قديم بقى أساس هجمات زي WannaCry، ومفيهوش الحماية الموجودة في النسخ الأحدث.",
        "في ويندوز: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol. في Samba: server min protocol = SMB2.",
        ("https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",)),
    "SMB-SIGNING": Issue(
        "medium", "SMB signing is not required", "توقيع SMB مش إجباري",
        "المهاجم على نفس الشبكة ممكن يمرّر جلسة مستخدم لسيرفر تاني (NTLM relay) ويدخل بصلاحياته.",
        "في ويندوز: Set-SmbServerConfiguration -RequireSecuritySignature $true. في Samba: server signing = mandatory.", (cwe(347),)),
    # SSH
    "SSH-V1": Issue(
        "high", "SSH protocol version 1 is supported", "SSH بيدعم الإصدار الأول القديم",
        "الإصدار الأول من SSH مكسور من ناحية التشفير.", "حدّث خادم SSH واسمح بالإصدار الثاني بس.", (cwe(327),)),
    "SSH-WEAK": Issue(
        "medium", "SSH offers weak algorithms", "SSH بيقبل خوارزميات ضعيفة",
        "الخوارزميات دي قديمة وبتسهّل كسر التشفير أو التلاعب بالاتصال.",
        "حدّث OpenSSH، وامسح الخوارزميات المذكورة من KexAlgorithms و Ciphers و MACs و HostKeyAlgorithms في sshd_config.", (cwe(327),)),
    "SSH-TERRAPIN": Issue(
        "medium", "SSH is exposed to the Terrapin attack (CVE-2023-48795)", "SSH معرّض لهجوم Terrapin",
        "حد في نص الاتصال يقدر يحذف رسايل من بداية الجلسة ويضعف حمايتها.",
        "حدّث السيرفر والعميل لـ OpenSSH 9.6 أو أحدث. كحل مؤقت عطّل chacha20-poly1305 وخوارزميات CBC مع EtM.",
        ("https://terrapin-attack.com/",)),
    # Web
    "HTTP-BASIC-PLAIN": Issue(
        "high", "Password prompt over unencrypted HTTP", "طلب كلمة سر على HTTP من غير تشفير",
        "كلمة السر بتتبعت بشكل يقدر أي حد على الشبكة يقراه.",
        "فعّل HTTPS وحوّل كل الزيارات ليه، واقفل الدخول من HTTP.", (cwe(319),)),
    "HTTP-LOGIN-PLAIN": Issue(
        "high", "Login page over unencrypted HTTP", "صفحة دخول على HTTP من غير تشفير",
        "كلمات السر اللي بتتكتب في الصفحة دي بتعدي على الشبكة مكشوفة.",
        "فعّل HTTPS وحوّل HTTP ليه. لو ده راوتر، فعّل الإدارة عبر HTTPS من الإعدادات.", (cwe(319),)),
    "WEB-GIT": Issue(
        "high", "The .git folder is public", "مجلد ‎.git مكشوف للكل",
        "ممكن تحميل كود الموقع كله، وغالبًا فيه كلمات سر ومفاتيح قديمة.",
        "امنع الوصول لأي مسار بيبدأ بنقطة في إعدادات السيرفر، وانشر الملفات المطلوبة بس، وغيّر أي مفاتيح كانت في الكود.", (cwe(538),)),
    "WEB-ENV": Issue(
        "critical", "The .env file is public", "ملف ‎.env مكشوف للكل",
        "الملف ده عادة فيه كلمات سر قواعد البيانات ومفاتيح الخدمات.",
        "امنع الوصول ليه فورًا وانقله برّه مجلد الموقع، وغيّر كل كلمات السر والمفاتيح اللي فيه.", (cwe(538),)),
    "WEB-LISTING": Issue(
        "medium", "Directory listing is enabled", "السيرفر بيعرض محتويات المجلدات",
        "أي زائر يقدر يتصفح الملفات ويلاقي نسخ احتياطية أو ملفات مش المفروض تتشاف.",
        "في Apache: Options -Indexes. في nginx: autoindex off.", (cwe(548),)),
    "WEB-HEADERS": Issue(
        "low", "Security headers are missing", "الموقع ناقصه رؤوس حماية",
        "الرؤوس دي بتخلّي المتصفح يمنع هجمات زي XSS و clickjacking.",
        "ضيف الرؤوس المذكورة في إعدادات السيرفر، وابدأ بـ X-Content-Type-Options: nosniff وبعدين Content-Security-Policy.",
        ("https://owasp.org/www-project-secure-headers/",)),
    "WEB-VERSION": Issue(
        "info", "The server announces its version", "السيرفر بيعلن رقم إصداره",
        "رقم الإصدار بيسهّل على المهاجم يدوّر على ثغرات مناسبة. إخفاؤه مش بديل عن التحديث.",
        "في Apache: ServerTokens Prod. في nginx: server_tokens off.", (cwe(200),)),
    # TLS
    "TLS-LEGACY": Issue(
        "medium", "Old TLS versions are accepted", "السيرفر بيقبل إصدارات TLS قديمة",
        "TLS 1.0 و 1.1 متوقفين رسميًا وفيهم نقاط ضعف معروفة.",
        "اسمح بـ TLS 1.2 و 1.3 بس في إعدادات السيرفر.", ("https://www.rfc-editor.org/rfc/rfc8996",)),
    "TLS-EXPIRED": Issue(
        "high", "The TLS certificate has expired", "شهادة TLS منتهية",
        "المستخدمين بيتعودوا يتجاهلوا تحذير المتصفح، وده بيسهّل انتحال الموقع.",
        "جدّد الشهادة وفعّل التجديد التلقائي، مثلًا بـ certbot.", (cwe(298),)),
    "TLS-EXPIRING": Issue(
        "low", "The TLS certificate expires within 30 days", "شهادة TLS قربت تنتهي",
        "لو انتهت، الخدمة هتقف أو هيظهر تحذير للمستخدمين.", "جدّدها دلوقتي وفعّل التجديد التلقائي."),
    "TLS-SELFSIGNED": Issue(
        "low", "The TLS certificate is self-signed", "شهادة TLS موقّعة ذاتيًا",
        "المتصفح مش قادر يتأكد من هوية السيرفر، فممكن حد ينتحله. ده شائع في الأجهزة الداخلية.",
        "استخدم شهادة من جهة معتمدة، أو CA داخلي موثوق على أجهزة المؤسسة.", (cwe(295),)),
    "TLS-WEAK-CERT": Issue(
        "medium", "The TLS certificate uses weak cryptography", "تشفير شهادة TLS ضعيف",
        "مفتاح قصير أو توقيع قديم بيسهّل تزوير الشهادة.",
        "اعمل شهادة جديدة بمفتاح RSA 2048 أو أكبر، أو ECDSA P-256، وتوقيع SHA-256.", (cwe(326),)),
}
