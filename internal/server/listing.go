package server

import (
	"net/http"
	"strconv"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// page is a parsed ?page=&limit=&sort= request. Every list endpoint answers with
// { items, total, page, limit, pages }.
type page struct {
	Page  int
	Limit int
	Sort  bson.D
}

func (p page) skip() int64 { return int64((p.Page - 1) * p.Limit) }

// parsePage reads page (1-based), limit (1..100, default 10) and sort ("field" or "-field").
// sortable maps public sort keys to document fields; def is used when sort is missing or unknown.
func parsePage(r *http.Request, sortable map[string]string, def string) page {
	q := r.URL.Query()
	p := page{Page: 1, Limit: 10}
	if n, err := strconv.Atoi(q.Get("page")); err == nil && n > 0 {
		p.Page = n
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		p.Limit = min(n, 100)
	}
	p.Sort = sortSpec(q.Get("sort"), sortable)
	if p.Sort == nil {
		p.Sort = sortSpec(def, sortable)
	}
	return p
}

func sortSpec(s string, sortable map[string]string) bson.D {
	dir := 1
	if strings.HasPrefix(s, "-") {
		dir, s = -1, s[1:]
	}
	field, ok := sortable[s]
	if !ok {
		return nil
	}
	d := bson.D{{Key: field, Value: dir}}
	if field != "_id" {
		d = append(d, bson.E{Key: "_id", Value: dir}) // stable order across pages
	}
	return d
}

func pageResult[T any](items []T, total int64, p page) map[string]any {
	if items == nil {
		items = []T{}
	}
	pages := (total + int64(p.Limit) - 1) / int64(p.Limit)
	return map[string]any{"items": items, "total": total, "page": p.Page, "limit": p.Limit, "pages": pages}
}

// paginate slices an in-memory list (used for small lists such as roles).
func paginate[T any](all []T, p page) []T {
	start := min(int(p.skip()), len(all))
	end := min(start+p.Limit, len(all))
	return all[start:end]
}

func containsFold(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), strings.ToLower(strings.TrimSpace(needle)))
}
