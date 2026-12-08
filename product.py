PRODUCT = {'slug': 'cache-privacy',
 'name': 'Cache Privacy',
 'pitch_ar': 'يفحص سياسة الكاش المشتركة للردود الحساسة مثل الفواتير، باستخدام ترويسات محفوظة '
             'وتصنيف حساسية يحدده مالكها.',
 'mission_ar': 'بعد تفعيل CDN، ظهر ردّ محلي لعينة فاتورة مصنّفة حساسة. افحص إن كانت ترويساته تسمح '
               'بتخزين مشترك يخص أكثر من مستخدم.',
 'interpret_ar': 'ردّ مصنّف حساس يعلن public، ولا يظهر منع صريح لخزن الردّ كاملاً في كاش مشترك. '
                 'هذا يستحق إجراءً عاجلاً، بدون ادعاء حدوث كشف فعلي.',
 'next_ar': 'اضبط Cache-Control: no-store لردود الفواتير التي لا يجوز تخزينها حتى في كاش المتصفح.',
 'limit_ar': 'يقرأ التعليمات التي وصلت في العينة؛ لا يستخرج محتوى CDN ولا يعرف كيف كوّن CDN مفتاح '
             'التخزين.',
 'target': 'high',
 'group': 'web',
 'group_ar': 'أمن الويب',
 'format_ar': 'ترويسات HTTP نصية محفوظة، أو JSON فيه headers وsensitive (اختياري: true أو false)',
 'example': 'examples/cache-audit.json',
 'command': 'cache-audit',
 'view_title': 'مراجعة منع تخزين الردود الحساسة',
 'view_metrics': [['explicitly_public', 'معلن للتخزين العام'],
                  ['restricted', 'قيود حاضرة في الرد'],
                  ['sensitivity_declared', 'السياق الحساس مصرح بيه']]}
