package store

// Rankings of the Dashboard: how many queries per day for each request type
// and, when turned on, for each domain and for each device in the list.
// Never addresses, never who visited what.

const rankingsSchema = `
CREATE TABLE IF NOT EXISTS rankings(
  day TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY(day, kind, name)
) WITHOUT ROWID;`

// Kinds of ranking.
const (
	RankType    = "type"
	RankDomain  = "domain"
	RankBlocked = "blocked"
	RankDevice  = "device" // name = id of the device
)

// RankRow: total of a name in a day (local time).
type RankRow struct {
	Day, Kind, Name string
	N               uint64
}

// RankDay: a day of a ranking.
type RankDay struct{ Day, Kind string }

// Rankings returns all the saved rows.
func (s *Store) Rankings() ([]RankRow, error) {
	rows, err := s.db.Query(`SELECT day,kind,name,n FROM rankings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RankRow
	for rows.Next() {
		var r RankRow
		if err := rows.Scan(&r.Day, &r.Kind, &r.Name, &r.N); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveRankings writes the totals (it does not add them up; 0 = remove) in a
// single transaction. The days in full are emptied first: rows holds all that
// is left of them. The days earlier than before are removed.
func (s *Store) SaveRankings(rows []RankRow, full []RankDay, before string) error {
	// the daily trim and the removal of old days delete names: overwrite the
	// freed space so they do not stay readable in the file (as DeleteRanking).
	if _, err := s.db.Exec(`PRAGMA secure_delete=ON`); err != nil {
		return err
	}
	defer s.db.Exec(`PRAGMA secure_delete=OFF`)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range full {
		if _, err := tx.Exec(`DELETE FROM rankings WHERE day=? AND kind=?`, d.Day, d.Kind); err != nil {
			return err
		}
	}
	put, err := tx.Prepare(`INSERT INTO rankings(day,kind,name,n) VALUES(?,?,?,?)
		ON CONFLICT(day,kind,name) DO UPDATE SET n=excluded.n`)
	if err != nil {
		return err
	}
	defer put.Close()
	for _, r := range rows {
		if r.N == 0 {
			_, err = tx.Exec(`DELETE FROM rankings WHERE day=? AND kind=? AND name=?`, r.Day, r.Kind, r.Name)
		} else {
			_, err = put.Exec(r.Day, r.Kind, r.Name, int64(r.N))
		}
		if err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM rankings WHERE day < ?`, before); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteRanking removes a ranking, or only one name of it (name not empty).
// The freed space is overwritten: the names do not stay in the file.
func (s *Store) DeleteRanking(kind, name string) error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM (SELECT 1 FROM rankings WHERE kind=? AND (?='' OR name=?) LIMIT 1)`,
		kind, name, name).Scan(&n); err != nil || n == 0 {
		return err
	}
	// a single connection (see Open): the pragma applies to the DELETE
	if _, err := s.db.Exec(`PRAGMA secure_delete=ON`); err != nil {
		return err
	}
	defer s.db.Exec(`PRAGMA secure_delete=OFF`)
	if _, err := s.db.Exec(`DELETE FROM rankings WHERE kind=? AND (?='' OR name=?)`, kind, name, name); err != nil {
		return err
	}
	_, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}
