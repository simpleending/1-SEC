package deepfake

// Words for the mail rules in languages that the first rules did not read.
// RE2 knows word borders only for plain ASCII letters, so words in other
// scripts, or with other first or last letters, stand without them.

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// A fake account warning: an account, its end, and haste.
	accountOther = regexp.MustCompile(`(?i)口座|アカウント|メール|パスワード|ログイン|認証|カード|账户|账号|帐户|帳戶|帳號|邮箱|郵箱|信箱|密码|密碼|계정|비밀번호|메일함|이메일|계좌|парол|уч[её]тн|аккаунт|почт|ящик|كلمة (المرور|السر)|حسابك|البريد|รหัสผ่าน|บัญชี|อีเมล|กล่องจดหมาย|mật khẩu|tài khoản|hộp thư|şifre|parola|hesab|posta kutu|hasł[oaue]|skrzynk|\bkont[oa]\b`)
	lostOther    = regexp.MustCompile(`(?i)停止|解約|ロック|無効|制限|凍結|有効期限|期限切れ|失効|利用できなく|使用できなく|使えなく|削除されます|冻结|停用|锁定|注销|过期|到期|失效|无法使用|无法收发|禁用|過期|鎖定|無法使用|만료|정지|잠[금깁]|차단|비활성|해지|삭제|이용할 수 없|사용할 수 없|истека|ист[её]к|заблокир|блокиров|отключ|приостанов|будет удал|تنتهي|انتهاء صلاحية|منتهية|إيقاف|تعليق|حظر|إغلاق|سيتم حذف|หมดอายุ|ระงับ|ถูกล็อ|ปิดใช้งาน|ปิดบัญชี|hết hạn|bị kh(óa|oá)|tạm (ngưng|kh(óa|oá))|vô hiệu|süresi dol|sona er|askıya|kapatıl|kilitlen|devre dışı|wyga(sa|śnie|sł)|zablokowan|zawieszon|dezaktyw|usunięt`)
	soonOther    = regexp.MustCompile(`(?i)\d+\s*(時間|日)以内|本日|今日|至急|直ちに|今すぐ|\d+\s*(小时|天|小時)内|立即|尽快|盡快|今天|马上|24点前|오늘|즉시|긴급|지금 바로|\d+\s*(시간|일)\s*(이내|안에)|сегодня|немедленно|срочно|в течение \d+|اليوم|فور[اً]|خلال \d+|عاجل|วันนี้|ทันที|ภายใน\s*\d+|ด่วน|hôm nay|ngay lập tức|trong vòng \d+|khẩn|bugün|hemen|derhal|\d+ saat|\bacil|dzisiaj|dziś|natychmiast|w ciągu \d+|pilne`)

	// Data that a thief wants and no office asks for through a link or a
	// picture code.
	secretData = regexp.MustCompile(`(?i)\b(credit|debit|bank|payment)?\s*card\s+(number|details|information|data)\b|\b(cvv2?|cvc2?)\b|\bsocial\s+security\s+number\b|\b(one.time|sms)\s+(verification\s+)?(code|password|passcode)\b|\bonline\s+banking\s+(password|log\s?in|details)\b|银行卡号|银行卡信息|卡号|身份证号|短信验证码|验证码|支付密码|銀行卡號|身分證字號|驗證碼|カード番号|カード情報|暗証番号|認証コード|セキュリティコード|マイナンバー|카드\s*번호|주민등록번호|인증\s*번호|계좌\s*번호|카드\s*비밀번호|\bn[uú]mero\s+de\s+(la\s+)?tarjeta|\bdatos\s+de\s+(la\s+|su\s+)?tarjeta|\bc[oó]digo\s+sms|\bnum[eé]ro\s+de\s+(votre\s+)?carte|\bcarte\s+bancaire|\bcode\s+(reçu\s+par\s+)?sms|cryptogramme|kartennummer|kreditkartendaten|sms-?(code|tan)\b|ausweisnummer|\bn[uú]mero\s+do\s+cart[aã]o|\bdados\s+do\s+cart[aã]o|\bc[oó]digo\s+(recebido\s+)?por\s+sms|\bnumero\s+(della\s+)?carta|\bdati\s+della\s+carta|\bcodice\s+sms|номер\s+(банковской\s+)?карты|данные\s+карты|код\s+из\s+(смс|sms)|رقم البطاقة|بيانات البطاقة|رمز التحقق|หมายเลขบัตร|เลขบัตรประชาชน|รหัส\s*otp|số thẻ|mã otp|số (cccd|cmnd|căn cước)|kart (numaras|bilgi)|kimlik numaras|sms (kodu|şifre)|numer\s+karty|dane\s+karty|kod\s+(z\s+)?sms|\bpesel\b|kaartnummer|kaartgegevens|burgerservicenummer`)
	enterWords = regexp.MustCompile(`(?i)\b(enter|fill\s+(in|out)|provide|submit|send|confirm|verify|update|register|type)\b|填写|输入|提供|登记|提交|发送|填寫|輸入|入力|登録|送信|記入|입력|제출|보내|\b(ingres[ea]|introdu[cz]|rellen|complet[ea]|env[ií]e|indiqu[ei]|saisi|renseign|remplissez|envoyez|preench|informe|digite|envie|insira|inserisc|compil|invia|eingeben|ausfüllen|angeben|senden|podaj|wpisz|uzupełnij|wyślij|invul|vul\s|voer|stuur|girin|doldur)|gib\s|geben\s+sie|введите|укажите|заполните|отправьте|أدخل|إدخال|املأ|أرسل|กรอก|ระบุ|\bnhập|điền|cung cấp|gönder`)
	// A warning never to hand such data out asks for nothing.
	warnsAgainst = regexp.MustCompile(`(?i)\b(never|do\s+not|don'?t|will\s+not|won'?t|nobody\s+will)\s+(ever\s+)?(\w+\s+)?(send|share|give|tell|enter|ask|request|disclose|reveal|provide|type)\b|请勿|切勿|不要(向|将|告诉|透露|提供|发送)|不会(向您)?(索要|要求)|請勿|教えないで|入力しないで|お聞きすることは(ありません|ございません)|求めることは(ありません|ございません)|알려주지 마|요구하지 않|\bnunca\s+(le\s+)?(comparta|envíe|pediremos|solicitaremos)|\bno\s+(comparta|envíe|facilite)|\bne\s+(communiquez|partagez|transmettez|donnez)|\bne\s+vous\s+demander|\b(niemals|nie)\s+(nach\s+)?|geben\s+sie\s+\S+\s+(niemals|nicht)|\bnunca\s+(pedimos|compartilhe)|\bnão\s+(compartilhe|envie|informe)|\bnon\s+(comunicare|condividere|inviare|chiederemo)|никогда не|не сообщайте|لا ت(شارك|رسل)|لن نطلب|อย่า(เปิดเผย|บอก|ส่ง)|không (chia sẻ|cung cấp)|paylaşmayın|\bnigdy\b|deel\s+(nooit|niet)|\bnooit\b`)
)

// asksForSecretData reports a sentence that asks the reader to hand out card,
// identity or one-time code data.
func asksForSecretData(text string) bool {
	if !secretData.MatchString(text) {
		return false
	}
	sentences := strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(".!?\n。！？｡", r) })
	for _, sentence := range sentences {
		if secretData.MatchString(sentence) && enterWords.MatchString(sentence) && !warnsAgainst.MatchString(sentence) {
			return true
		}
	}
	return false
}

// accountWarning is a message that says that an account ends soon.
func accountWarning(t core.RuleText) bool {
	return (t.Match(mailboxWord) || t.Match(accountOther)) && (t.Match(mailboxLost) || t.Match(lostOther)) && (t.Match(mailboxSoon) || t.Match(soonOther))
}

// Programs that nobody sends inside a locked archive for a good reason.
var runsAtOnce = regexp.MustCompile(`(?i)[\pL\pN_)\]-]\.(lnk|exe|scr|jse|vbs|vbe|hta|wsf|pif|cpl)\b`)

// referenceWord is a payment or order number such as PR-1224 or INV-2026-0042.
var referenceWord = regexp.MustCompile(`\b[A-Z]{1,6}[-_ /]?(\d{4}[-_/])?\d{3,12}\b`)

// financeChannel is a request that was made inside the finance system itself.
var financeChannel = regexp.MustCompile(`(?i)^(finance|erp|accounting|treasury|accounts[ _-]?payable)([ _-]?(system|app|module|platform|workflow))?$|^(sap|netsuite|dynamics|oracle[ _-]financials)$`)
