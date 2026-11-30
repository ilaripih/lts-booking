package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	defaultPageSize = 25
	maxPageSize     = 100
)

type cursorPageParams struct {
	limit       int
	afterToken  string
	beforeToken string
}

func parseCursorPageParams(m map[string]any) (cursorPageParams, error) {
	limit := defaultPageSize
	if _, hasLimit := m["limit"]; hasLimit {
		parsedLimit, ok := paramInt(m, "limit")
		if !ok || parsedLimit < 1 || parsedLimit > maxPageSize {
			return cursorPageParams{}, errors.New("invalid_parameter")
		}
		limit = parsedLimit
	}

	afterToken, _ := paramString(m, "after")
	beforeToken, _ := paramString(m, "before")
	if afterToken != "" && beforeToken != "" {
		return cursorPageParams{}, errors.New("invalid_parameter")
	}

	return cursorPageParams{
		limit:       limit,
		afterToken:  afterToken,
		beforeToken: beforeToken,
	}, nil
}

func encodeCursorToken(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursorToken(token string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return errors.New("invalid_cursor")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("invalid_cursor")
	}
	return nil
}

func setPaginationLinkHeader(w http.ResponseWriter, links PaginationLinks) {
	var linkHeaders []string
	if links.Prev != "" {
		linkHeaders = append(linkHeaders, fmt.Sprintf("<%s>; rel=\"prev\"", links.Prev))
	}
	if links.Next != "" {
		linkHeaders = append(linkHeaders, fmt.Sprintf("<%s>; rel=\"next\"", links.Next))
	}
	if len(linkHeaders) > 0 {
		w.Header().Set("Link", strings.Join(linkHeaders, ", "))
	}
}

func cloneFilter(src bson.M) bson.M {
	dst := make(bson.M, len(src))
	maps.Copy(dst, src)
	return dst
}

type cursorPageSpec[T any, C any] struct {
	collection    *mongo.Collection
	baseFilter    bson.M
	projection    bson.M
	primaryDir    int
	params        cursorPageParams
	decodeCursor  func(string) (C, error)
	encodeCursor  func(C) string
	cursorOfItem  func(T) C
	buildFilter   func(cursor C, dir int) bson.M
	buildSort     func(dir int) bson.D
	buildPageLink func(limit int, cursorParam, cursorValue string) string
}

type cursorPageResult[T any] struct {
	Items      []T
	Limit      int
	HasNext    bool
	HasPrev    bool
	NextCursor string
	PrevCursor string
	Links      PaginationLinks
}

func hasDocumentBeyond(ctx context.Context, c *mongo.Collection, filter bson.M, sort bson.D) (bool, error) {
	opts := options.FindOne().
		SetSort(sort).
		SetProjection(bson.M{"_id": 1})
	err := c.FindOne(ctx, filter, opts).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func executeCursorPage[T any, C any](ctx context.Context, spec cursorPageSpec[T, C]) (*cursorPageResult[T], int, error) {
	hasAfter := spec.params.afterToken != ""
	hasBefore := spec.params.beforeToken != ""

	queryDir := spec.primaryDir
	findFilter := spec.baseFilter
	if hasAfter {
		cursor, err := spec.decodeCursor(spec.params.afterToken)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		findFilter = spec.buildFilter(cursor, queryDir)
	} else if hasBefore {
		cursor, err := spec.decodeCursor(spec.params.beforeToken)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		queryDir = -spec.primaryDir
		findFilter = spec.buildFilter(cursor, queryDir)
	}

	opts := options.Find().
		SetSort(spec.buildSort(queryDir)).
		SetLimit(int64(spec.params.limit + 1))
	if spec.projection != nil {
		opts.SetProjection(spec.projection)
	}

	cur, err := spec.collection.Find(ctx, findFilter, opts)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	items := make([]T, 0, spec.params.limit+1)
	if err := cur.All(ctx, &items); err != nil {
		return nil, http.StatusInternalServerError, err
	}

	hasMoreInQueryDir := len(items) > spec.params.limit
	if hasMoreInQueryDir {
		items = items[:spec.params.limit]
	}

	if hasBefore {
		slices.Reverse(items)
	}

	var hasNext, hasPrev bool
	if len(items) > 0 {
		first := items[0]
		last := items[len(items)-1]
		switch {
		case hasBefore:
			hasPrev = hasMoreInQueryDir
			hasNext, err = hasDocumentBeyond(
				ctx,
				spec.collection,
				spec.buildFilter(spec.cursorOfItem(last), spec.primaryDir),
				spec.buildSort(spec.primaryDir),
			)
			if err != nil {
				return nil, http.StatusInternalServerError, err
			}
		case hasAfter:
			hasNext = hasMoreInQueryDir
			hasPrev, err = hasDocumentBeyond(
				ctx,
				spec.collection,
				spec.buildFilter(spec.cursorOfItem(first), -spec.primaryDir),
				spec.buildSort(-spec.primaryDir),
			)
			if err != nil {
				return nil, http.StatusInternalServerError, err
			}
		default:
			hasNext = hasMoreInQueryDir
			hasPrev = false
		}
	}

	res := &cursorPageResult[T]{
		Items:   items,
		Limit:   spec.params.limit,
		HasNext: hasNext,
		HasPrev: hasPrev,
	}
	if hasNext && len(items) > 0 {
		last := items[len(items)-1]
		res.NextCursor = spec.encodeCursor(spec.cursorOfItem(last))
		res.Links.Next = spec.buildPageLink(spec.params.limit, "after", res.NextCursor)
	}
	if hasPrev && len(items) > 0 {
		first := items[0]
		res.PrevCursor = spec.encodeCursor(spec.cursorOfItem(first))
		res.Links.Prev = spec.buildPageLink(spec.params.limit, "before", res.PrevCursor)
	}

	return res, http.StatusOK, nil
}
