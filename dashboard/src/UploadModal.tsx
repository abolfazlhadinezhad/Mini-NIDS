import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { Activity, FileText, LoaderCircle, UploadCloud } from "lucide-react";
import { Modal } from "./Modal";
import { bytesLabel, type Run } from "./shared";

export function UploadModal({
  onClose,
  onRun,
}: {
  onClose: () => void;
  onRun: (run: Run) => void;
}) {
  const [file, setFile] = useState<File>();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const request = useRef<XMLHttpRequest | null>(null);
  const select = (candidate?: File) => {
    setError("");
    if (!candidate) return;
    if (candidate.size > 1024 ** 3) {
      setError("The maximum capture size is 1 GiB.");
      return;
    }
    setFile(candidate);
  };
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!file || loading) return;
    const body = new FormData();
    body.append("capture", file);
    setLoading(true);
    setError("");
    const xhr = new XMLHttpRequest();
    request.current = xhr;
    xhr.open("POST", "/api/runs");
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable)
        setProgress(Math.round((event.loaded / event.total) * 100));
    };
    xhr.onload = () => {
      setLoading(false);
      let result;
      try {
        result = JSON.parse(xhr.responseText);
      } catch {
        setError("Invalid server response.");
        return;
      }
      if (xhr.status === 202) onRun(result);
      else setError(result.error || "Upload failed.");
    };
    xhr.onerror = () => {
      setLoading(false);
      setError("Could not connect to the analysis server.");
    };
    xhr.send(body);
  }
  return (
    <Modal
      title="Analyze a capture"
      onClose={() => {
        request.current?.abort();
        onClose();
      }}
    >
      <p className="muted modal-copy">
        Upload a recorded network capture. Mini-NIDS will analyze the packets
        and create a new report.
      </p>
      <form onSubmit={submit}>
        <div
          className="drop-zone"
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault();
            if (!loading) select(event.dataTransfer.files[0]);
          }}
        >
          {file ? <FileText size={34} /> : <UploadCloud size={35} />}
          <strong>{file ? file.name : "Drop a PCAP file here"}</strong>
          <span>
            {file ? bytesLabel(file.size) : "PCAP or PCAPNG · up to 1 GiB"}
          </span>
          <input
            ref={input}
            type="file"
            accept=".pcap,.pcapng,.cap,application/octet-stream"
            hidden
            onChange={(event) => select(event.target.files?.[0])}
          />
          <button
            type="button"
            className="secondary-button"
            disabled={loading}
            onClick={() => input.current?.click()}
          >
            {file ? "Choose another file" : "Browse files"}
          </button>
        </div>
        {loading && (
          <div className="upload-progress">
            <progress max="100" value={progress} />
            <span>{progress}% uploaded</span>
          </div>
        )}
        {error && (
          <p role="alert" className="error-message">
            {error}
          </p>
        )}
        <button
          className="primary-button modal-submit"
          disabled={!file || loading}
        >
          {loading ? (
            <LoaderCircle className="spin" size={17} />
          ) : (
            <Activity size={17} />
          )}
          {loading ? "Uploading capture…" : "Start analysis"}
        </button>
      </form>
    </Modal>
  );
}
