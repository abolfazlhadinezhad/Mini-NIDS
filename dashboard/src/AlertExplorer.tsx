import {
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  LoaderCircle,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import {
  fmt,
  total,
  utc,
  type Overview,
  type Alert,
  type AlertPage,
} from "./shared";

type AlertExplorerProps = {
  overview: Overview;
  results: AlertPage | null;
  alertError: string;
  search: string;
  attack: string;
  rule: string;
  page: number;
  setSearch: (value: string) => void;
  setAttack: (value: string) => void;
  setRule: (value: string) => void;
  setPage: (value: number) => void;
  setDetail: (value: Alert) => void;
};

export function AlertExplorer({
  overview,
  results,
  alertError,
  search,
  attack,
  rule,
  page,
  setSearch,
  setAttack,
  setRule,
  setPage,
  setDetail,
}: AlertExplorerProps) {
  const { stats } = overview;
  const count = total(stats.alerts_emitted);
  return (
    <section className="panel alerts-panel" id="alerts">
      <div className="panel-heading alert-heading">
        <div>
          <h2>
            Security alerts <span className="count-pill">{fmt(count)}</span>
          </h2>
          <p>Investigate suspicious activity detected by the rule engine.</p>
        </div>
        <span className="alert-context">
          <ShieldAlert size={16} /> Rule-based detection
        </span>
      </div>
      <div className="filters">
        <label className="search-input">
          <Search size={18} />
          <input
            aria-label="Search alerts"
            placeholder="Search address, rule or evidence…"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
          />
          {search && (
            <button
              className="icon-button"
              aria-label="Clear search"
              onClick={() => {
                setSearch("");
                setPage(1);
              }}
            >
              <X size={15} />
            </button>
          )}
        </label>
        <label className="filter-select">
          <select
            aria-label="Attack type"
            value={attack}
            onChange={(event) => {
              setAttack(event.target.value);
              setPage(1);
            }}
          >
            <option value="">All attack types</option>
            {overview.attacks.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
          <ChevronDown size={15} />
        </label>
        <label className="filter-select">
          <select
            aria-label="Detection rule"
            value={rule}
            onChange={(event) => {
              setRule(event.target.value);
              setPage(1);
            }}
          >
            <option value="">All rules</option>
            {Object.keys(stats.alerts_emitted)
              .sort()
              .map((value) => (
                <option key={value}>{value}</option>
              ))}
          </select>
          <ChevronDown size={15} />
        </label>
        {(search || attack || rule) && (
          <button
            className="text-button"
            onClick={() => {
              setSearch("");
              setAttack("");
              setRule("");
              setPage(1);
            }}
          >
            Reset filters
          </button>
        )}
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Rule ID</th>
              <th>Attack type</th>
              <th>Source address</th>
              <th>Destination address</th>
              <th>
                <span className="sr-only">View details</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {alertError ? (
              <tr>
                <td colSpan={6} className="table-empty">
                  {alertError}
                </td>
              </tr>
            ) : !results ? (
              <tr>
                <td colSpan={6} className="table-empty">
                  <LoaderCircle className="spin" size={19} /> Loading alerts…
                </td>
              </tr>
            ) : !results.items.length ? (
              <tr>
                <td colSpan={6} className="table-empty">
                  {count
                    ? "No alerts match these filters."
                    : "No security alerts were emitted for this capture."}
                </td>
              </tr>
            ) : (
              results.items.map((alert, index) => (
                <tr key={`${alert.timestamp}-${alert.rule_id}-${index}`}>
                  <td className="timestamp">{utc(alert.timestamp)}</td>
                  <td>
                    <span className="rule-badge">{alert.rule_id}</span>
                  </td>
                  <td>
                    <span className="attack-cell">
                      <span />
                      {alert.attack}
                    </span>
                  </td>
                  <td className="ip">{alert.src}</td>
                  <td className="ip">{alert.dst}</td>
                  <td>
                    <button
                      className="icon-button details-button"
                      title="View alert evidence"
                      aria-label={`View ${alert.rule_id} alert evidence`}
                      onClick={() => setDetail(alert)}
                    >
                      <ArrowRight size={17} />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <div className="table-footer">
        <span>
          {results
            ? `Showing ${results.total ? (page - 1) * results.limit + 1 : 0}–${Math.min(page * results.limit, results.total)} of ${fmt(results.total)} alerts`
            : "Loading matching alerts…"}
        </span>
        <div className="pagination">
          <button
            className="icon-button"
            aria-label="Previous page"
            disabled={page === 1 || !results}
            onClick={() => setPage(page - 1)}
          >
            <ChevronLeft size={18} />
          </button>
          <span>Page {page}</span>
          <button
            className="icon-button"
            aria-label="Next page"
            disabled={!results || page * results.limit >= results.total}
            onClick={() => setPage(page + 1)}
          >
            <ChevronRight size={18} />
          </button>
        </div>
      </div>
    </section>
  );
}
