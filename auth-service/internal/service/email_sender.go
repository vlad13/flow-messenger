package service

type EmailSender interface {
	SendVerificationEmail(userEmail string, verificationCode string) error
}
