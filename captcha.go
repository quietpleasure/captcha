package captcha

import (
	"encoding/json"
	"net/http"
	"net/url"
)

type Config struct {
	PublicKey string `yaml:"public_key"`
	PrivatKey string `yaml:"privat_key"`
}

type GoogleRecaptchaResponse struct {
	Success            bool     `json:"success"`
	ChallengeTimestamp string   `json:"challenge_ts"`
	Hostname           string   `json:"hostname"`
	ErrorCodes         []string `json:"error-codes"`
}

// This will handle the reCAPTCHA verification between your server to Google's server
// reCAPTCHA v2
// https://www.google.com/recaptcha/admin/create
func (g *GoogleRecaptchaResponse) ValidateReCAPTCHA(publicKey, privatKey string) (bool, error) {

	// Check this URL verification details from Google
	// https://developers.google.com/recaptcha/docs/verify
	req, err := http.PostForm(
		"https://www.google.com/recaptcha/api/siteverify",
		url.Values{
			"secret":   {privatKey},
			"response": {publicKey},
		})
	if err != nil { // Handle error from HTTP POST to Google reCAPTCHA verify server
		return false, err
	}
	defer req.Body.Close()

	//Read the response from Google and decode the JSON response from Google
	if err := json.NewDecoder(req.Body).Decode(g); err != nil {
		return false, err
	}
	// body, err := io.ReadAll(req.Body) // Read the response from Google
	// if err != nil {
	// 	return false, err
	// }

	// err = json.Unmarshal(body, g) // Parse the JSON response from Google
	// if err != nil {
	// 	return false, err
	// }

	return g.Success, nil
}
