package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func generateSelfSignedCert() (tls.Certificate, error) {
	// Generate RSA key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate private key: %w", err)
	}

	// Create certificate template
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization:  []string{"Test Webhook Server"},
			Country:       []string{"US"},
			Province:      []string{""},
			Locality:      []string{""},
			StreetAddress: []string{""},
			PostalCode:    []string{""},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Add localhost and local IP addresses to certificate
	template.DNSNames = append(template.DNSNames, "localhost")
	template.IPAddresses = append(template.IPAddresses, net.IPv4(127, 0, 0, 1))
	template.IPAddresses = append(template.IPAddresses, net.ParseIP("::1"))

	// Generate certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create certificate: %w", err)
	}

	// Encode certificate and key to PEM format
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to marshal private key: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privDER,
	})

	// Create TLS certificate
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create TLS certificate: %w", err)
	}

	return cert, nil
}

func webhookHandler(w http.ResponseWriter, r *http.Request) {
	// Read the request body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		log.Printf("Error reading request body: %v", err)
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	// Print request details to stdout
	fmt.Printf("\n=== Webhook Received ===\n")
	fmt.Printf("Time: %s\n", time.Now().Format(time.RFC3339))
	fmt.Printf("Method: %s\n", r.Method)
	fmt.Printf("URL: %s\n", r.URL.String())
	fmt.Printf("Remote Address: %s\n", r.RemoteAddr)
	fmt.Printf("Headers:\n")
	for key, values := range r.Header {
		for _, value := range values {
			fmt.Printf("  %s: %s\n", key, value)
		}
	}
	fmt.Printf("Body:\n%s\n", string(body))
	fmt.Printf("========================\n")

	// Check if we should produce an error (via env var or CLI flag)
	if shouldProduceErrors() {
		log.Printf("produce-errors enabled, returning 500 error")
		http.Error(w, "Internal Server Error (produce-errors enabled)", http.StatusInternalServerError)
		return
	}

	// Return success response
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("Webhook received successfully\n"))
}

func shouldProduceErrors() bool {
	// Support both env var and CLI flag
	// Env var names supported: PRODUCE_ERRORS | PRODUCE_ERROR
	if os.Getenv("PRODUCE_ERRORS") != "" || os.Getenv("PRODUCE_ERROR") != "" {
		return true
	}
	// Check CLI flag --produce-errors
	for _, arg := range os.Args[1:] {
		if arg == "--produce-errors" || arg == "-produce-errors" {
			return true
		}
	}
	return false
}

func main() {
	// Parse CLI flags (simple manual parsing to avoid extra deps)
	insecure := false
	port := ""
	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "--insecure" || arg == "-insecure" {
			insecure = true
		} else if arg == "--port" || arg == "-port" {
			if i+1 < len(os.Args) {
				port = os.Args[i+1]
				i++
			} else {
				log.Fatalf("--port flag requires a value (e.g., --port 8081)")
			}
		} else if strings.HasPrefix(arg, "--port=") {
			port = strings.TrimPrefix(arg, "--port=")
		} else if strings.HasPrefix(arg, "-port=") {
			port = strings.TrimPrefix(arg, "-port=")
		}
	}
	// Set up logging
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)

	// Default ports if not provided
	if port == "" {
		if insecure {
			port = "8080"
		} else {
			port = "8443"
		}
	}

	// Set up HTTP server
	mux := http.NewServeMux()
	mux.HandleFunc("/", webhookHandler)

	if insecure {
		// Start HTTP without TLS
		server := &http.Server{
			Addr:    ":" + port,
			Handler: mux,
		}
		log.Printf("Starting INSECURE HTTP webhook server on port %s (no TLS)", port)
		if shouldProduceErrors() {
			log.Printf("WARNING: produce-errors enabled - server will return 500 errors")
		}
		log.Printf("Server is ready to receive webhooks at http://localhost:%s", port)
		if err := server.ListenAndServe(); err != nil {
			log.Fatalf("Failed to start HTTP server: %v", err)
		}
		return
	}

	// Secure (default) mode with self-signed TLS on chosen port
	log.Println("Generating self-signed certificate...")
	cert, err := generateSelfSignedCert()
	if err != nil {
		log.Fatalf("Failed to generate self-signed certificate: %v", err)
	}
	// Create TLS config
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}

	server := &http.Server{Addr: ":" + port, Handler: mux, TLSConfig: tlsConfig}

	log.Printf("Starting HTTPS webhook server on port %s", port)
	log.Printf("Using ephemeral self-signed certificate")
	if shouldProduceErrors() {
		log.Printf("WARNING: produce-errors enabled - server will return 500 errors")
	}
	log.Printf("Server is ready to receive webhooks at https://localhost:%s", port)

	if err := server.ListenAndServeTLS("", ""); err != nil {
		log.Fatalf("Failed to start HTTPS server: %v", err)
	}
}
