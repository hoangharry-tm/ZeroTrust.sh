// Copyright 2026 Minh Hoang Ton
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package targeting: import boundary analysis.
//
// Classifies source files by the package categories they import, without
// inspecting method names. Works for any HTTP framework because even custom
// frameworks must eventually import a canonical networking/IO package.
//
// Classification is purely structural: a file is a source boundary if it
// imports an HTTP/IO package; a sink boundary if it imports a DB/exec/fs
// package; an auth boundary if it imports an auth/session package.

package targeting

import (
	"bufio"
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// BoundaryKind is a bitmask classifying the role of a source file's imports.
// Multiple bits may be set (e.g. a controller that also talks to a DB).
type BoundaryKind uint8

const (
	//nolint:revive
	BoundaryNone    BoundaryKind = 0
	BoundarySource  BoundaryKind = 1 << iota // imports HTTP / external-input packages
	BoundarySink                             // imports DB / exec / filesystem packages
	BoundaryAuth                             // imports auth / session / JWT packages
	BoundaryStorage                          // imports DB/cache/file-write packages (persistence)
)

// FileClass holds the boundary classification for one source file.
type FileClass struct {
	Path  string
	Bound BoundaryKind
}

// sourcePkgPrefixes lists import substrings whose presence marks a file as
// receiving external input. Keyed by file extension.
//
// Custom frameworks built on top of these packages will import them
// (directly or transitively), so their application-layer files inherit
// BoundarySource through the import graph even when the custom wrapper
// is an external dependency.
var sourcePkgPrefixes = map[string][]string{
	".java": {
		"javax.servlet", "jakarta.servlet",
		"org.springframework.web",
		"javax.ws.rs", "jakarta.ws.rs",
		"io.javalin", "io.vertx.web",
		"io.micronaut.http", "io.quarkus.vertx.http",
		"ratpack.handling",
	},
	".py": {
		"flask", "django.http", "django.views", "django.shortcuts",
		"fastapi", "aiohttp.web", "tornado.web",
		"starlette", "bottle", "falcon", "quart", "sanic",
		"litestar",
		// Django REST Framework: official quickstart docs show
		// "from rest_framework import routers, serializers, viewsets" —
		// the canonical import for DRF, the dominant Django REST toolkit,
		// which was previously invisible since "django.http" /
		// "django.views" don't appear in DRF-only view files.
		"rest_framework",
	},
	".go": {
		`"net/http"`,
		`"github.com/gin-gonic/gin"`,
		`"github.com/labstack/echo"`,
		`"github.com/gofiber/fiber"`,
		`"github.com/gorilla/mux"`,
		`"github.com/julienschmidt/httprouter"`,
		`"github.com/go-chi/chi"`,
		`"github.com/valyala/fasthttp"`,
		// gRPC-Go: pkg.go.dev/google.golang.org/grpc shows import path
		// "google.golang.org/grpc" and "Imported by: 270,134" — a server
		// built with Server.Serve(lis) receives external network input just
		// as much as an HTTP handler, so it belongs in the source boundary.
		`"google.golang.org/grpc"`,
	},
}

// sinkPkgPrefixes lists import substrings whose presence marks a file as
// performing a privileged operation (DB read/write, OS exec, filesystem write).
var sinkPkgPrefixes = map[string][]string{
	".java": {
		"java.sql", "javax.sql", "jakarta.persistence",
		"org.springframework.data", "org.springframework.jdbc",
		"org.hibernate", "com.mongodb",
		"java.io.File", "java.nio.file",
		"java.lang.Runtime", "java.lang.ProcessBuilder",
		"org.springframework.ldap",
		// io.micronaut.data: mvnrepository.com/artifact/io.micronaut.data
		// confirms this Maven groupId (micronaut-data-jpa /
		// micronaut-data-hibernate-jpa) and Micronaut's own repository
		// guide shows repositories extending CrudRepository under this
		// package — a popular JPA/Hibernate persistence layer distinct
		// from the plain org.springframework.data / org.hibernate entries
		// already present.
		"io.micronaut.data",
	},
	".py": {
		"sqlite3", "psycopg2", "pymysql", "sqlalchemy",
		"django.db", "pymongo", "redis", "motor", "aiomysql",
		"subprocess", "paramiko", "fabric",
		// "os" is intentionally omitted — nearly every file imports os.
		// We catch exec sinks via subprocess.
		// peewee, tortoise-orm, sqlmodel: verified via each package's PyPI
		// page — "from peewee import *", "from tortoise import ...",
		// "from sqlmodel import Field, SQLModel, ..." are the canonical
		// import forms. All are popular DB-facing ORMs not covered by the
		// existing sqlalchemy/django.db/pymongo entries.
		"peewee", "tortoise", "sqlmodel",
		// asyncpg: PyPI page confirms "import asyncpg" and
		// Production/Stable status; a widely used async Postgres driver
		// (benchmarked ~5x faster than psycopg3 per its own docs).
		"asyncpg",
	},
	".go": {
		`"database/sql"`,
		`"gorm.io/gorm"`,
		`"go.mongodb.org/mongo-driver"`,
		`"github.com/jmoiron/sqlx"`,
		`"os/exec"`,
		`"github.com/go-redis/redis"`,
		`"github.com/redis/go-redis"`,
		// entgo.io/ent and github.com/uptrace/bun: pkg.go.dev confirms exact
		// import paths "entgo.io/ent" (imported by 4,006) and
		// "github.com/uptrace/bun" (SQL-first ORM for Postgres/MySQL/
		// MSSQL/SQLite/Oracle) — both are DB-access ORMs missing from this
		// list, which previously only covered gorm/mongo-driver/sqlx.
		`"entgo.io/ent"`,
		`"github.com/uptrace/bun"`,
		// xorm.io/xorm: found live to be a real gap during the Gitea
		// CVE-2026-22874 benchmark — Gitea's DB layer (models/db,
		// models/webhook, etc.) is built on XORM, not any ORM already in
		// this list. pkg.go.dev confirms "xorm.io/xorm" as the current
		// canonical import path (the project moved off the older
		// "github.com/go-xorm/xorm"). A real, actively-used Go ORM this
		// list had zero coverage for.
		`"xorm.io/xorm"`,
		// Filesystem read/serve — found live to be a real, previously-total
		// gap: this list had zero filesystem coverage (DB/exec/redis only),
		// so CWE-22 (path traversal) could never produce a sink seed for Go
		// at all, regardless of reasoning quality. Confirmed against two
		// real CVEs this session: Grafana CVE-2021-43798 (getPluginAssets
		// calling os.Open on a user-influenced path) and Gogs
		// CVE-2018-18925 (Zip Slip via archive/zip during repo migration) —
		// both structurally invisible to targeting before this. Unlike
		// Python's deliberate omission of bare "os" (too noisy there,
		// caught via subprocess instead), Go has no equivalent narrower
		// signal for plain file I/O, so "os" is included here despite being
		// a common import — the alternative is missing this entire CWE
		// class for the language.
		`"os"`,
		`"io/ioutil"`,
		`"path/filepath"`,
		`"archive/zip"`,
		// net/http — found live to be a real, previously-total gap during
		// the Gitea CVE-2026-22874 benchmark: this list had zero network
		// coverage (DB/exec/filesystem only), so CWE-918 (SSRF) could never
		// produce a Targeting-level sink seed for Go on its own merits —
		// backwardReachable (targeting.go, gates EVERY surface, primary and
		// second-order alike) is built entirely from this list, so a
		// function whose only dangerous behavior is an outbound HTTP
		// request (e.g. services/webhook/deliver.go's
		// webhookHTTPClient.Do(...) call into hostmatcher's allow-list) was
		// structurally invisible to Targeting regardless of Contracts'
		// separate, already-correct CWE-918 SinkAnchors ("http.Client" etc.)
		// — those only fire on a surface Targeting already let through.
		// Mirrors Contracts' own Go CWE-918 SinkAnchors list exactly.
		`"net/http"`,
	},
}

// authPkgPrefixes lists import substrings whose presence marks a file as
// containing auth / session / identity-check logic.
var authPkgPrefixes = map[string][]string{
	".java": {
		"org.springframework.security",
		"javax.servlet.http.HttpSession",
		"jakarta.servlet.http.HttpSession",
		"io.jsonwebtoken",
		"org.keycloak",
		"com.auth0",
		"io.micronaut.security",
	},
	".py": {
		"flask_login", "flask_jwt", "flask_jwt_extended",
		"django.contrib.auth",
		"fastapi_users", "fastapi.security",
		"jose", "jwt", "authlib",
		"itsdangerous",
	},
	".go": {
		`"github.com/golang-jwt/jwt"`,
		`"github.com/dgrijalva/jwt-go"`,
		`"github.com/lestrrat-go/jwx"`,
		`"golang.org/x/oauth2"`,
		`"github.com/casbin/casbin"`,
	},
}

// storagePkgPrefixes lists import substrings whose presence marks a file as
// performing persistence writes (DB, cache, file writes).
var storagePkgPrefixes = map[string][]string{
	".java": {
		"org.springframework.data",
		"org.hibernate",
		"javax.persistence",
		"jakarta.persistence",
		"redis.clients",
		"com.google.cloud.storage",
		"software.amazon.awssdk.services.s3",
		// io.micronaut.data: see justification in sinkPkgPrefixes above —
		// same package covers persistence writes, not just reads.
		"io.micronaut.data",
		// com.azure.storage: Microsoft Learn's official Java quickstart for
		// Azure Blob Storage shows "import com.azure.storage.blob.*;" as
		// the canonical persistence import — this Go/Python storage list
		// already had AWS/GCP cloud-storage coverage but no Azure entry
		// for any language.
		"com.azure.storage",
	},
	".py": {
		"sqlalchemy", "django.db",
		"pymongo", "motor",
		"redis", "aioredis",
		"boto3", "botocore",
		// peewee, tortoise, sqlmodel, asyncpg: same ORMs/driver as added to
		// sinkPkgPrefixes above — persistence libraries belong in both
		// categories, matching how sqlalchemy/django.db/pymongo/motor are
		// already duplicated across sink and storage here.
		"peewee", "tortoise", "sqlmodel", "asyncpg",
		// google.cloud: PyPI's google-cloud-storage quickstart shows
		// "from google.cloud import storage" — the only Python cloud-storage
		// coverage here was boto3/botocore (AWS); GCS was a total gap.
		"google.cloud",
		// azure.storage: PyPI's azure-storage-blob docs show
		// "from azure.storage.blob import BlobServiceClient" — Azure had no
		// Python coverage at all in this list.
		"azure.storage",
	},
	".go": {
		`"database/sql"`,
		`"go.mongodb.org/mongo-driver"`,
		`"github.com/go-redis/redis"`,
		`"gorm.io/gorm"`,
		`"github.com/jackc/pgx"`,
		`"github.com/lib/pq"`,
		// entgo.io/ent, github.com/uptrace/bun: same ORMs added to
		// sinkPkgPrefixes above — persistence libraries, so they belong in
		// storage too (matching gorm.io/gorm's existing duplication).
		`"entgo.io/ent"`,
		`"github.com/uptrace/bun"`,
		// xorm.io/xorm: same real gap as sinkPkgPrefixes above, found live
		// during the Gitea CVE-2026-22874 benchmark — Gitea's own DB
		// abstraction (models/db) is built on XORM, so DetectSecondOrder's
		// storage-boundary classification needs this too, or files that
		// directly import xorm (e.g. models/db) never get tagged
		// BoundaryStorage at all.
		`"xorm.io/xorm"`,
		// AWS/GCP/Azure Go cloud-storage SDKs: pkg.go.dev confirms exact
		// import paths "github.com/aws/aws-sdk-go-v2/service/s3",
		// "cloud.google.com/go/storage", and root module
		// "github.com/Azure/azure-sdk-for-go" (all subpackages nest under
		// this root, e.g. .../sdk/storage/azblob) — this Go storage list
		// previously had zero cloud-object-storage coverage, unlike Java's
		// com.google.cloud.storage / software.amazon.awssdk.services.s3.
		`"github.com/aws/aws-sdk-go-v2/service/s3"`,
		`"cloud.google.com/go/storage"`,
		`"github.com/Azure/azure-sdk-for-go"`,
	},
}

// skipDirs are directory name substrings that are always excluded from the walk.
var skipDirs = []string{
	"vendor", "node_modules", ".git",
	"target", "build", "dist", "__pycache__",
	".gradle", ".mvn",
	"test", "tests", "it", // skip test source trees (src/test/java, src/it/java)
}

// classifyFile reads up to maxImportLines lines of path and returns the OR of
// all boundary kinds whose package prefixes appear in the import block.
// Returns BoundaryNone on unsupported extensions or unreadable files.
func classifyFile(path string) BoundaryKind {
	ext := filepath.Ext(path)
	srcs := sourcePkgPrefixes[ext]
	sinks := sinkPkgPrefixes[ext]
	auths := authPkgPrefixes[ext]
	storage := storagePkgPrefixes[ext]
	if len(srcs)+len(sinks)+len(auths)+len(storage) == 0 {
		return BoundaryNone
	}

	f, err := os.Open(path)
	if err != nil {
		return BoundaryNone
	}
	defer f.Close()

	// Stopping heuristic: imports are normally near the top of the file, but
	// a long license header / generated-code banner / run of blank lines can
	// push the real import block down arbitrarily far. A fixed line-count
	// cap alone silently misses that block (see
	// TestClassifyFile_KnownGap_LongHeaderPushesImportPastLineCap, which
	// documented this before this fix). Instead:
	//   1. Skip blank/comment/license-header lines for free — they don't
	//      count against any budget — until we've seen the first
	//      import-shaped line.
	//   2. Once we've seen real code (non-blank, non-comment, non-import),
	//      we've clearly left the import block: allow a small fixed
	//      lookahead (importLookaheadLines) to tolerate imports split
	//      across lines or unusually ordered, then stop.
	//   3. An overall hard ceiling (maxScanLines) backstops pathological
	//      files (no real code, or heavily obfuscated) from an unbounded
	//      scan.
	const (
		maxScanLines         = 2000 // hard ceiling — backstop for pathological files
		importLookaheadLines = 20   // grace period once real code is seen
	)

	var bound BoundaryKind
	all := BoundarySource | BoundarySink | BoundaryAuth | BoundaryStorage

	seenImport := false  // have we seen at least one import-shaped line?
	leftImports := false // have we seen the first real-code line after imports?
	lookaheadRemaining := importLookaheadLines

	scanner := bufio.NewScanner(f)
	n := 0
	for n < maxScanLines && scanner.Scan() {
		n++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		matched := false
		for _, p := range srcs {
			if strings.Contains(line, p) {
				bound |= BoundarySource
				matched = true
			}
		}
		for _, p := range sinks {
			if strings.Contains(line, p) {
				bound |= BoundarySink
				matched = true
			}
		}
		for _, p := range auths {
			if strings.Contains(line, p) {
				bound |= BoundaryAuth
				matched = true
			}
		}
		for _, p := range storage {
			if strings.Contains(line, p) {
				bound |= BoundaryStorage
				matched = true
			}
		}
		if bound == all {
			break // found everything, stop early
		}

		if matched || looksLikeImportLine(trimmed) {
			seenImport = true
			continue
		}

		if leftImports {
			lookaheadRemaining--
			if lookaheadRemaining <= 0 {
				break
			}
			continue
		}

		if trimmed == "" || looksLikeCommentOrHeaderLine(trimmed) {
			continue // free — doesn't count against any budget
		}

		// First non-blank, non-comment, non-import "real code" line: we've
		// left the import block. If we've already seen at least one import,
		// start the lookahead grace period; otherwise (a file with no
		// imports at all, e.g. pure Go stdlib-free code) stop immediately.
		leftImports = true
		if !seenImport {
			break
		}
		lookaheadRemaining--
	}
	if err := scanner.Err(); err != nil {
		slog.Error("bufio.Scanner error at file import_boundary.go func classifyFile",
			"err", err)
	}
	return bound
}

// looksLikeImportLine reports whether a trimmed line looks like an import
// statement. Deliberately simple prefix checks, not a full per-language
// import grammar — good enough to recognise "we're in the import block".
func looksLikeImportLine(trimmed string) bool {
	switch {
	case strings.HasPrefix(trimmed, "import "), trimmed == "import (", trimmed == "import":
		return true // Go / Java / Python "import X"
	case strings.HasPrefix(trimmed, "from ") && strings.Contains(trimmed, " import "):
		return true // Python "from X import Y"
	default:
		return false
	}
}

// looksLikeCommentOrHeaderLine reports whether a trimmed line looks like a
// comment or license-header line that should be skipped for free before the
// first import is seen. Simple substring/prefix checks — not real
// comment-parsing.
func looksLikeCommentOrHeaderLine(trimmed string) bool {
	switch {
	case strings.HasPrefix(trimmed, "//"),
		strings.HasPrefix(trimmed, "/*"),
		strings.HasPrefix(trimmed, "*"),
		strings.HasPrefix(trimmed, "#"),
		strings.HasPrefix(trimmed, `"""`),
		strings.HasPrefix(trimmed, "package "): // Go/Java package decl precedes imports
		return true
	default:
		return false
	}
}

// AnalyzeImports walks root and returns the boundary classification for every
// source file that imports at least one recognised package.
// Files in vendor/build/test directories are skipped.
// Returns a map keyed by absolute file path.
func AnalyzeImports(ctx context.Context, root string) (map[string]FileClass, error) {
	result := make(map[string]FileClass)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // soft — skip unreadable entries
		}
		if d.IsDir() {
			name := d.Name()
			for _, skip := range skipDirs {
				if strings.EqualFold(name, skip) {
					return filepath.SkipDir
				}
			}
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		ext := filepath.Ext(path)
		if ext != ".java" && ext != ".py" && ext != ".go" {
			return nil
		}

		bound := classifyFile(path)
		if bound != BoundaryNone {
			result[path] = FileClass{Path: path, Bound: bound}
		}
		return nil
	})
	if err != nil {
		return result, err
	}

	slog.Debug("import_boundary: analysis complete",
		slog.String("root", root),
		slog.Int("boundary_files", len(result)))
	return result, nil
}
