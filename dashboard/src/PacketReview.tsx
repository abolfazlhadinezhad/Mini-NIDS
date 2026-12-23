import { useState } from "react";
import { ArrowRight, ChevronLeft, ChevronRight } from "lucide-react";
import { Modal } from "./Modal";
import { fmt, utc } from "./shared";

const labels = {
  supported: "Slowloris supported",
  likely_false: "Likely false alarm",
  scan_like: "Scan-like, unresolved",
  uncertain: "Insufficient evidence",
};

type Verdict = keyof typeof labels;
type Evidence = {
  id: string;
  frame: number;
  timestamp: string;
  verdict: Verdict;
  src: string;
  dst: string;
} & (
  | {
      rule: "HTTP-1";
      age_seconds: number;
      extensions: number;
      parallel_streams: number;
      stream: number;
      ack_frame: number;
      response_frame: number;
    }
  | {
      rule: "SCAN-UDP";
      ports: number;
      reply_ports: number;
      same_size_pairs: number;
      refused_ports: number;
      context_ports: number;
      context_refusals: number;
    }
);

export type Review = {
  alerts: Evidence[];
  counts: Partial<Record<Verdict, number>>;
  http_streams: number;
  udp_context: [string, string];
};

function Breakdown({ row, review }: { row: Evidence; review: Review }) {
  if (row.rule === "HTTP-1")
    return (
      <>
        <p>
          Stream {row.stream} stayed incomplete for {row.age_seconds} seconds by
          this alert. The client extended the header {row.extensions} times. The
          server acknowledged the new bytes in frame {row.ack_frame} and later
          returned HTTP 400 in frame {row.response_frame}.
        </p>
        <p>
          {row.parallel_streams} parallel streams showed the same behavior in
          the retrospective review. Multiple alerts can describe one incident.
        </p>
      </>
    );
  return (
    <>
      <p>
        In the preceding 10 seconds, {fmt(row.ports)} destination ports received
        datagrams. Replies arrived from {row.reply_ports} ports within two
        seconds. Of these, {row.same_size_pairs} shared the most common request
        and reply sizes. ICMP port refusals matched {row.refused_ports} ports.
      </p>
      <p>
        Across this pair from {utc(review.udp_context[0])} to{" "}
        {utc(review.udp_context[1])} UTC, {fmt(row.context_ports)} ports were
        contacted and {row.context_refusals} ICMP port refusals were observed.
      </p>
      <p>
        {row.verdict === "likely_false"
          ? "Consistent two-way exchanges suggest application traffic."
          : "The traffic resembles a scan. Confirming intent requires endpoint logs or scenario labels."}
      </p>
    </>
  );
}

export function PacketReview({ review }: { review: Review }) {
  // Filter the full review before slicing it into pages. IDs stay stable in the PDF.
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState(0);
  const [detail, setDetail] = useState<Evidence>();
  const items = review.alerts.filter(
    (row) => !filter || row.verdict === filter,
  );
  const limit = 6;
  return (
    <section className="panel packet-review" aria-label="Packet evidence">
      <div className="panel-heading">
        <div>
          <h2>Packet review · {review.alerts.length} alerts</h2>
          <p>
            Original captures checked against each alert. Select a finding to
            filter the evidence.
          </p>
        </div>
      </div>
      <div className="review-tabs">
        <button
          aria-pressed={!filter}
          onClick={() => {
            setPage(0);
            setFilter("");
          }}
        >
          All {review.alerts.length}
        </button>
        {(Object.keys(labels) as Verdict[])
          .filter((key) => review.counts[key])
          .map((key) => (
            <button
              key={key}
              aria-pressed={filter === key}
              onClick={() => {
                setPage(0);
                setFilter(key);
              }}
            >
              <strong>{review.counts[key]}</strong> {labels[key]}
            </button>
          ))}
      </div>
      <p className="forest-note">
        The HTTP alerts came from {review.http_streams} triggering TCP streams.
        UDP findings are estimates. The original 27 incident labels and
        precision calculation stay separate.
      </p>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Rule</th>
              <th>Frame</th>
              <th>Destination</th>
              <th>Finding</th>
              <th>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {items.slice(page * limit, (page + 1) * limit).map((row) => (
              <tr key={row.id}>
                <td>{row.id}</td>
                <td>{row.rule}</td>
                <td>{row.frame}</td>
                <td>{row.dst}</td>
                <td className={row.verdict}>{labels[row.verdict]}</td>
                <td>
                  <button
                    className="icon-button details-button"
                    aria-label={`Evidence for ${row.id}`}
                    onClick={() => setDetail(row)}
                  >
                    <ArrowRight size={17} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="table-footer">
        <span>
          {page * limit + 1}–{Math.min(items.length, (page + 1) * limit)} of{" "}
          {items.length} alerts
        </span>
        <div className="pagination">
          <button
            className="icon-button"
            disabled={!page}
            aria-label="Previous findings"
            onClick={() => setPage(page - 1)}
          >
            <ChevronLeft size={17} />
          </button>
          <button
            className="icon-button"
            disabled={(page + 1) * limit >= items.length}
            aria-label="Next findings"
            onClick={() => setPage(page + 1)}
          >
            <ChevronRight size={17} />
          </button>
        </div>
      </div>
      {detail && (
        <Modal
          title={detail.id + " · " + labels[detail.verdict]}
          onClose={() => setDetail(undefined)}
        >
          <div className="review-evidence">
            <strong>
              {detail.src} → {detail.dst}
            </strong>
            <p className="muted">
              {detail.rule === "HTTP-1"
                ? "DoS-slowloris-stu.pcap"
                : "DNSspoofing-stu.pcap"}
              {" · "}Frame {detail.frame}
              <br />
              {utc(detail.timestamp)} UTC
            </p>
            <Breakdown row={detail} review={review} />
          </div>
        </Modal>
      )}
    </section>
  );
}
