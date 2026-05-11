package novelty

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sirupsen/logrus"
)

// Detector evaluates whether an observed (service, package, dst_ip, dst_port)
// tuple is novel — i.e., never seen in the last 14 days.
type Detector struct {
	pool *pgxpool.Pool
	log  *logrus.Entry
}

// NoveltyResult describes the outcome of a detection check.
type NoveltyResult struct {
	IsNovel   bool
	FirstSeen *time.Time
	LastSeen  *time.Time
}

func NewDetector(pool *pgxpool.Pool) *Detector {
	return &Detector{
		pool: pool,
		log:  logrus.WithField("component", "novelty-detector"),
	}
}

// Check returns true if the given tuple has NOT been observed in the last 14 days.
// It also upserts the observation window so subsequent identical events are not novel.
func (d *Detector) Check(
	ctx context.Context,
	serviceName, namespace, packageName, dstIP string,
	dstPort int32,
) (*NoveltyResult, error) {
	// 1. Attempt to update last_seen for an existing row.
	updateSQL := `
		UPDATE service_package_destinations
		SET last_seen = now()
		WHERE service_name = $1
		  AND namespace = $2
		  AND package_name = $3
		  AND dst_ip = $4
		  AND dst_port = $5
		RETURNING first_seen, last_seen
	`
	var firstSeen, lastSeen pgtype.Timestamp
	err := d.pool.QueryRow(ctx, updateSQL,
		serviceName, namespace, packageName, dstIP, dstPort,
	).Scan(&firstSeen, &lastSeen)

	if err == nil {
		// Existing observation — not novel.
		return &NoveltyResult{
			IsNovel:   false,
			FirstSeen: &firstSeen.Time,
			LastSeen:  &lastSeen.Time,
		}, nil
	}

	// 2. No existing row — insert and report as novel.
	insertSQL := `
		INSERT INTO service_package_destinations
			(service_name, namespace, package_name, dst_ip, dst_port, first_seen, last_seen)
		VALUES ($1, $2, $3, $4, $5, now(), now())
		ON CONFLICT (service_name, namespace, package_name, dst_ip, dst_port)
		DO UPDATE SET last_seen = now()
		RETURNING first_seen, last_seen
	`
	err = d.pool.QueryRow(ctx, insertSQL,
		serviceName, namespace, packageName, dstIP, dstPort,
	).Scan(&firstSeen, &lastSeen)
	if err != nil {
		return nil, fmt.Errorf("upsert observation: %w", err)
	}

	d.log.WithFields(logrus.Fields{
		"service":     serviceName,
		"package":     packageName,
		"dst_ip":      dstIP,
		"dst_port":    dstPort,
		"first_seen":  firstSeen.Time,
	}).Info("novelty detected")

	return &NoveltyResult{
		IsNovel:   true,
		FirstSeen: &firstSeen.Time,
		LastSeen:  &lastSeen.Time,
	}, nil
}
