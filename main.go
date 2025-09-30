package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type RequestBody struct {
	UserID string
	Role   string
}

var key = []byte("clave-ultra-privada")

func main() {
	http.HandleFunc("/welcome", authMiddleware(welcomeHandler))
	http.HandleFunc("/generateToken", generateJWT)
	log.Println("Server running on port: 8053")
	if err := http.ListenAndServe(":8053", nil); err != nil {
		log.Fatal("Imposible to run the server")
	}
}

func welcomeHandler(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("Welcome, handler works"))
}

func generateJWT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	buffer, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Error reading the body", http.StatusBadRequest)
		return
	}
	var request RequestBody
	err = json.Unmarshal(buffer, &request)
	if err != nil {
		http.Error(w, "Error unmarshaling the request", http.StatusBadRequest)
		return
	}
	claims := jwt.MapClaims{
		"sub":  request.UserID,
		"role": request.Role,
		"exp":  time.Now().Add(time.Minute * 5).Unix(),
		"iat":  time.Now().Unix(),
	}
	jwtToken := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, err := jwtToken.SignedString(key)
	if err != nil {
		fmt.Println("Error signing JWT")
	}
	buffer, err = json.Marshal(signedToken)
	if err != nil {
		fmt.Println("Error marshalling token")
	}
	w.Write(buffer)
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" || !strings.Contains(authHeader, "Bearer") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		token := strings.TrimPrefix(authHeader, "Bearer ")

		newToken, err := jwt.Parse(token, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, errors.New("error validating algorithm")
			}
			return key, nil
		})
		if err != nil {
			fmt.Println("Error creating the new token")
		}
		_, ok := newToken.Claims.(jwt.MapClaims)
		if !ok || !newToken.Valid {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}
}
