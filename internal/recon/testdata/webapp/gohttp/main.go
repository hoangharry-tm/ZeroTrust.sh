// Deliberately vulnerable net/http fixture for recon tests. Never deploy.
package main

import (
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os/exec"
)

var db *sql.DB

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /accounts/{id}", accountHandler)
	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		out, _ := exec.Command("sh", "-c", r.FormValue("cmd")).Output()
		w.Header().Set("Content-Type", "text/plain")
		w.Write(out)
	})
	mux.HandleFunc("POST /fetch", fetchHandler)
	http.ListenAndServe(":8080", mux)
}

func accountHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rows, err := db.Query(fmt.Sprintf("SELECT name FROM accounts WHERE id = '%s'", id))
	if err != nil {
		return
	}
	defer rows.Close()
	fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
}

func fetchHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.FormValue("url"))
	if err != nil {
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}
