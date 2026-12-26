package email

import (
	"bytes"
	"embed"
	"errors"
	"html/template"

	rsnd "github.com/resend/resend-go/v4"
)

type Resend struct {
	apiKey    string
	emailFrom string
}

func NewResend(apiKey string, emailFrom string) *Resend {
	return &Resend{
		apiKey:    apiKey,
		emailFrom: emailFrom,
	}
}

// эта строка (гоу:эмбед) указывает компилятору Go включить HTML-файлы в бинарный файл приложения во время сборки
// embed.FS — файловая система, в которой будут доступны встроенные файлы
//
//go:embed templates/*.html
var templatesFS embed.FS

func (s *Resend) SendVerificationEmail(userEmail string, verificationCode string) error {

	// Преимущества по сравнению с использованием template.ParseFiles:
	// - HTML-шаблон встраивается непосредственно в бинарный файл.
	// - Не нужно копировать папку templates в Docker image.
	t1, err := template.ParseFS(templatesFS, "templates/verification_email.html")
	if err != nil {
		return err
	}

	data := map[string]any{
		"code": verificationCode,
	}
	var buf bytes.Buffer
	if err := t1.Execute(&buf, data); err != nil {
		return err
	}

	// sending emal
	client := rsnd.NewClient(s.apiKey)
	params := &rsnd.SendEmailRequest{
		To:      []string{userEmail},
		From:    s.emailFrom,
		Html:    buf.String(),
		Subject: "Confirm your account",
		// Cc:      []string{"cc@example.com"},
		// Bcc:     []string{"bcc@example.com"},
		// ReplyTo: "replyto@example.com",
	}
	_, err = client.Emails.Send(params)
	if err != nil {
		return errors.New("Error sending email:" + err.Error())
	}

	return nil
}
