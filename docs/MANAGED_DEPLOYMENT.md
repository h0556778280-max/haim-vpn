# פריסה מנוהלת (Always-on VPN ומדיניות מרחוק)

## מה האפליקציה תומכת
- Always-on VPN דרך `DevicePolicyManager.setAlwaysOnVpnPackage(admin, "com.aistudio.netwall.jstarx", lockdown)`.
  המערכת מפעילה את השירות בעצמה (אתחול, שינוי רשת), בלי ממשק ובלי `prepare()`.
- מדיניות מרחוק (managed configuration), המפתחות ב-`app_restrictions.xml`:
  `default_new_app_action`, `default_system_app_action` (ALLOW / BLOCK / DOMAIN_FILTER),
  `global_domain_mode` (WHITELIST_ONLY / BLACKLIST_ONLY), `logging_enabled` (בוליאני).
  ערך מנוהל גובר על הגדרת המשתמש. מפתח שלא נשלח נשאר בשליטת המשתמש.
  ערך שאינו חוקי מתעלמים ממנו ומוצגת התראה עם שם המפתח בלבד.

## חשוב: חסימת "הגדרות VPN" (`DISALLOW_CONFIG_VPN`)
לפי התיעוד של אנדרואיד, כשהמגבלה פעילה על אנדרואיד 7 ומעלה, אפליקציית VPN מתחילה
**רק אם ה-DPC הגדיר אותה כ-Always-on** (`setAlwaysOnVpnPackage`). אפליקציית VPN אחרת, או Always-on שהמשתמש
הגדיר בהגדרות המערכת, לא תתחיל. לכן יש להגדיר את האפליקציה כ-Always-on דרך ה-DPC, לא להסתפק בחסימת ההגדרות.
כדי למנוע הסרה של האפליקציה: `DevicePolicyManager.setUninstallBlocked(admin, pkg, true)`.
כדי למנוע עקיפה דרך adb: `DISALLOW_DEBUGGING_FEATURES`.

## בדיקה עם Test DPC
שמות התפריטים ב-Test DPC משתנים בין גרסאות.
1. התקנת Test DPC (`com.afwsamples.testdpc`) והפיכתו לבעלים של המכשיר או לפרופיל עבודה.
   בעלים של מכשיר (מכשיר אחרי איפוס, בלי חשבונות):
   `adb shell dpm set-device-owner com.afwsamples.testdpc/.DeviceAdminReceiver`
2. התקנת שתי האפליקציות (VPN והגדרות), באותו מפתח חתימה, במכשיר (או בפרופיל העבודה).
3. ב-Test DPC: תפריט הרשת, "Set always-on VPN", לבחור את `com.aistudio.netwall.jstarx`.
   לבדוק פעם בלי lockdown ופעם עם lockdown.
4. מדיניות: "Manage app restrictions" (Managed configurations), לבחור את האפליקציה ולהגדיר את המפתחות.
5. חסימת "Configure VPN" ב-User restrictions, ולוודא שה-VPN עדיין עולה.

### רשימת בדיקה
- אתחול מכשיר: ה-VPN עולה לבד אחרי הפתיחה הראשונה. עד אז, עם lockdown, אין אינטרנט (מכוון).
- מצב טיסה: כיבוי והדלקה, ה-VPN חוזר.
- מעבר בין Wi-Fi לנתונים סלולריים, ה-VPN נשאר.
- הריגת התהליך: `adb shell am kill com.aistudio.netwall.jstarx` (לא `force-stop`), השירות עולה מחדש.
- שינוי מדיניות בזמן שה-VPN פועל: הערך החדש חל בלי הפעלה מחדש (גם בממשק ההגדרות).
- ערך לא חוקי (למשל `default_new_app_action = INHERIT`): מופיעה התראה והמפתח לא מוחל.
- lockdown כשה-VPN למטה (למשל הרג השירות): אין אינטרנט עד שהוא חוזר.
- הסרת מדיניות מרחוק: ההגדרות חוזרות לערכי המשתמש.
- זרימה ידנית: הפעלה וכיבוי מהכפתור באפליקציה עובדים כרגיל בלי DPC.

## מגבלות ידועות
- Direct Boot לא נתמך: ההגדרות והכללים נשמרים באחסון שנפתח רק אחרי נעילת המסך הראשונה.
- ממשק ההגדרות לא מסמן אילו ערכים מנוהלים. הערך המנוהל פשוט גובר.
