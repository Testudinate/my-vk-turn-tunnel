package relay

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// adminHandler — /healthz (живость цикла) и /stats (JSON-снимок).
// Без аутентификации: слушает только loopback (проверяет Config.validate).
func (s *Server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.healthy() {
			http.Error(w, "stale\n", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(s.Snapshot())
	})
	return mux
}

// healthy — сервер не останавливается и janitor недавно отметился.
func (s *Server) healthy() bool {
	if s.closing.Load() {
		return false
	}
	last := time.Unix(0, s.beat.Load())
	limit := 3 * s.tick
	if limit < 15*time.Second {
		limit = 15 * time.Second
	}
	return time.Since(last) < limit
}

func (s *Server) serveAdmin() {
	defer s.tasks.Done()
	srv := &http.Server{
		Handler:           s.adminHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		<-s.runCtx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(s.adminLn); err != nil && err != http.ErrServerClosed {
		s.log.Error("admin http", "err", err)
	}
}
