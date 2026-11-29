import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { id } from "ethers";
import { AdminView } from "../../src/views/AdminView.jsx";
import { CustodianView } from "../../src/views/CustodianView.jsx";
import { CenterView } from "../../src/views/CenterView.jsx";
import { AuditorView } from "../../src/views/AuditorView.jsx";
import { reduceEvents } from "../../src/lib/timeline.js";
import { addr, bytes32, CENTER_A, CUST_A, makeApi, makePaper, OWNER } from "../helpers/fixtures.js";

const Q = { fromBlock: 0, pageSize: 2000 };
const T = 2_000_000_000;
const paper = makePaper({ releaseTime: T });

describe("B3 admin view", () => {
  it("the confirmation names the role and the checksummed address", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi);
    render(<AdminView api={api} />);
    const target = addr(0x4004);
    await user.type(screen.getByLabelText(/Account address/), target.toLowerCase());
    await user.click(screen.getByRole("button", { name: /Review grantRole/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading")).toHaveTextContent("Grant CENTER_ROLE");
    expect(screen.getByTestId("tx-summary")).toHaveTextContent(`Grant CENTER_ROLE to ${target}`);
    expect(api.prepare).toHaveBeenCalledWith("grantRole", [id("CENTER_ROLE"), target]);
    expect(api.send).not.toHaveBeenCalled();
  });

  it("revoke uses revokeRole and names the role", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi);
    render(<AdminView api={api} />);
    await user.selectOptions(screen.getByLabelText("Role"), "OWNER_ROLE");
    await user.click(screen.getByRole("radio", { name: "Revoke" }));
    await user.type(screen.getByLabelText(/Account address/), addr(0x4005));
    await user.click(screen.getByRole("button", { name: /Review revokeRole/ }));
    expect(await screen.findByTestId("tx-summary")).toHaveTextContent("Revoke OWNER_ROLE from");
  });

  it("a bad checksum is refused and no dialog opens", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi);
    render(<AdminView api={api} />);
    const good = addr(0xabcdef);
    const i = [...good].findIndex((c, idx) => idx > 1 && /[a-fA-F]/.test(c));
    const bad = good.slice(0, i) + (good[i] === good[i].toUpperCase() ? good[i].toLowerCase() : good[i].toUpperCase()) + good.slice(i + 1);
    await user.type(screen.getByLabelText(/Account address/), bad);
    await user.click(screen.getByRole("button", { name: /Review grantRole/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Checksum/);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("B4 custodian view", () => {
  const timeline = reduceEvents([
    { eventName: "ShareDeliveryRecorded", args: { paperId: paper.paperId, custodian: CUST_A, center: CENTER_A, success: true, timestamp: 1n }, blockNumber: 9, index: 0, transactionHash: "0xa" },
    { eventName: "ShareDeliveryRecorded", args: { paperId: paper.paperId, custodian: CUST_A, center: addr(0x3002), success: false, timestamp: 2n }, blockNumber: 9, index: 1, transactionHash: "0xa" },
  ]);

  it("lists its papers, a chain-time countdown, its delivery records, and the local-state notice", async () => {
    const api = makeApi(vi, { papers: [paper], clockTs: T - 90, timeline });
    render(<CustodianView api={api} account={CUST_A} queryOpts={Q} />);
    expect(await screen.findByText(/Sealed: 00:01:30 to T/)).toBeInTheDocument();
    expect(screen.getByText(/local delivery state/)).toBeInTheDocument();
    expect(screen.getByText("Delivered (self-reported)")).toBeInTheDocument();
    expect(screen.getByText("Failed (self-reported)")).toBeInTheDocument();
  });

  it("has no transaction controls", async () => {
    const api = makeApi(vi, { papers: [paper], clockTs: T - 90, timeline });
    render(<CustodianView api={api} account={CUST_A} queryOpts={Q} />);
    await screen.findByText(/Sealed/);
    expect(screen.getAllByRole("button").map((b) => b.textContent)).toEqual(["Refresh"]);
  });
});

describe("B5 center view", () => {
  const centerPapers = [{ ...paper, center: { address: CENTER_A, endpoint: "https://center-a.example.org/receive-share", publicKey: "PEM", authorized: true } }];

  it("lists authorized papers and probes /health only when asked, without credentials", async () => {
    const user = userEvent.setup();
    const fetchImpl = vi.fn(async () => ({ ok: true, status: 200 }));
    const api = makeApi(vi, { clockTs: T + 5, centerPapers });
    render(<CenterView api={api} account={CENTER_A} queryOpts={Q} fetchImpl={fetchImpl} />);
    expect(await screen.findByText("Released (latest block ≥ T)")).toBeInTheDocument();
    expect(fetchImpl).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: /Probe \/health/ }));
    expect(await screen.findByText("Reachable")).toBeInTheDocument();
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe("https://center-a.example.org/health");
    expect(init.credentials).toBe("omit");
    expect(init.headers).toBeUndefined();
  });

  it("a fetch failure is reported as blocked (CORS / mixed content), not as down", async () => {
    const user = userEvent.setup();
    const fetchImpl = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    const api = makeApi(vi, { clockTs: T - 5, centerPapers });
    render(<CenterView api={api} account={CENTER_A} queryOpts={Q} fetchImpl={fetchImpl} />);
    await user.click(await screen.findByRole("button", { name: /Probe \/health/ }));
    expect(await screen.findByText("Probe blocked")).toBeInTheDocument();
    expect(screen.getByTestId("probe-detail")).toHaveTextContent(/does not prove the center is down/);
  });

  it("never mentions or requests the admin /status token in a request", async () => {
    const api = makeApi(vi, { clockTs: T - 5, centerPapers });
    render(<CenterView api={api} account={CENTER_A} queryOpts={Q} />);
    expect(await screen.findByText(/never asks for, stores or sends/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/token/i)).toBeNull();
  });
});

describe("B6 auditor view", () => {
  const P = bytes32("aud");
  const timeline = reduceEvents([
    { eventName: "PaperRegistered", args: { paperId: P, owner: OWNER, cid: "Qm", fileHash: P, releaseTime: 5n, threshold: 2, custodians: [CUST_A] }, blockNumber: 1, index: 0, transactionHash: "0x1" },
    { eventName: "CenterAuthorized", args: { paperId: P, center: CENTER_A, publicKey: "k", endpoint: "=HYPERLINK(1)" }, blockNumber: 2, index: 0, transactionHash: "0x2" },
    { eventName: "ShareDeliveryRecorded", args: { paperId: P, custodian: CUST_A, center: CENTER_A, success: true, timestamp: 9n }, blockNumber: 3, index: 0, transactionHash: "0x3" },
  ]);

  it("shows the full timeline, the limitation and revert notes, and paging info", async () => {
    const api = makeApi(vi, { timeline });
    render(<AuditorView api={api} queryOpts={Q} />);
    await screen.findByText("Center authorized");
    expect(screen.getAllByRole("row")).toHaveLength(4);
    expect(screen.getByText(/self-reports by custodians/)).toBeInTheDocument();
    expect(screen.getByText(/reverted leaves no event/)).toBeInTheDocument();
    expect(screen.getByTestId("paging-info")).toHaveTextContent("paged queries");
  });

  it("filters by actor and exports exactly the filtered rows as CSV", async () => {
    const user = userEvent.setup();
    const download = vi.fn();
    const api = makeApi(vi, { timeline });
    render(<AuditorView api={api} queryOpts={Q} download={download} />);
    await screen.findByText("Center authorized");
    // CENTER_A is the subject of the authorization and of the delivery record, not of the registration
    await user.type(screen.getByLabelText(/Filter by actor/), CENTER_A);
    await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(3));
    await user.click(screen.getByRole("button", { name: /Export 2 events as CSV/ }));
    const csv = download.mock.calls[0][0];
    expect(csv.trim().split("\r\n")).toHaveLength(3);
  });
});
