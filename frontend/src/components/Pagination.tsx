interface Props {
  page: number
  pages: number
  total: number
  pageSize: number
  onPage: (page: number) => void
}

export function Pagination({ page, pages, total, pageSize, onPage }: Props) {
  if (total === 0) return null
  const start = (page - 1) * pageSize + 1
  const end = Math.min(total, page * pageSize)
  return (
    <nav className="pagination" aria-label="Pagination">
      <span className="muted small">Showing {start}–{end} of {total}</span>
      <div className="row gap">
        <button type="button" className="btn secondary" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <span className="small" aria-current="page">Page {page} of {pages}</span>
        <button type="button" className="btn secondary" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </nav>
  )
}
