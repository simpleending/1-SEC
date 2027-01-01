package mailfile

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/deepfake"
)

// Each number is one line of a QR code. It says https://login.harborline-secure.example/a
const lookAlikeCode = `1fce847f 10431941 174e345d 1756bb5d 1755975d 104c5041 1fd5557f 90100 18edee18 ba46e36 acb6070 14b64248 155c42e1 1235b373
	1744fd6c 7210235 c79ea0c 10283777 1cc5fb89 11927220 167609f7 19f518 1fd0ff5c 10519312 1747b3fa 174c318d 174720fe 1056325d 1fd23a24`

func codePicture(t *testing.T) string {
	t.Helper()
	const unit, border = 4, 4
	rows := strings.Fields(lookAlikeCode)
	size := len(rows) + 2*border
	p := image.NewGray(image.Rect(0, 0, size*unit, size*unit))
	for i := range p.Pix {
		p.Pix[i] = 255
	}
	for y, row := range rows {
		var bits int
		if _, err := fmt.Sscanf(row, "%x", &bits); err != nil {
			t.Fatal(err)
		}
		for x := range rows {
			for i := range unit * unit {
				if bits>>(len(rows)-1-x)&1 == 1 {
					p.Set((x+border)*unit+i%unit, (y+border)*unit+i/unit, color.Black)
				}
			}
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, p); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func TestQRCodeInAMail(t *testing.T) {
	const top = "From: IT <it@helpers.example>\nTo: anna@harborline.example\nSubject: Your password\nContent-Type: multipart/related; boundary=b\n\n--b\nContent-Type: text/html\n\n"
	const text = "<p>Please verify your password today. Scan the picture with your phone.</p>"
	code := codePicture(t)
	judge, err := deepfake.NewJudge(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer judge.Close()
	for name, mail := range map[string]string{
		"inline":     top + text + "<img src=\"cid:a\">\n--b\nContent-Type: image/png\nContent-ID: <a>\nContent-Transfer-Encoding: base64\n\n" + code + "\n--b--\n",
		"attached":   top + text + "\n--b\nContent-Type: image/png; name=a.png\nContent-Disposition: attachment; filename=a.png\nContent-Transfer-Encoding: base64\n\n" + code + "\n--b--\n",
		"other kind": top + text + "\n--b\nContent-Type: application/octet-stream; name=a.dat\nContent-Transfer-Encoding: base64\n\n" + code + "\n--b--\n",
		"in page":    top + text + `<img src="data:image/png;base64,` + code + "\">\n--b--\n",
	} {
		m, err := Parse([]byte(mail))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(m.Event.Details["picture_codes"]); got != "[https://login.harborline-secure.example/a]" || m.Pictures != 0 || len(m.Gaps) != 0 {
			t.Errorf("%s: %s %d %q", name, got, m.Pictures, m.Gaps)
			continue
		}
		found := false
		for _, a := range judge.Mail(m.Event) {
			found = found || a.Type == "look_alike_link" && a.Severity >= core.SeverityMedium && strings.Contains(a.Description, "QR code")
		}
		if !found {
			t.Errorf("%s: the link in the picture was not judged", name)
		}
	}

	m, err := Parse([]byte(top + text + "\n--b\nContent-Type: image/png; name=a.png\nContent-Transfer-Encoding: base64\n\n" + code[:len(code)/8*4] + "\n--b--\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Pictures != 1 || m.Event.Details["pictures_not_read"] != 1 || len(m.Gaps) != 0 || m.Event.Details["mail_incomplete"] != nil || m.Event.Details["picture_codes"] != nil {
		t.Errorf("a broken picture: %d %q %v", m.Pictures, m.Gaps, m.Event.Details)
	}
}
