import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { OwnerView } from "../../src/views/OwnerView.jsx";
import { addr, CENTER_A, makeApi, makePaper, OTHER, OWNER, publicKeyPem } from "../helpers/fixtures.js";

const T = 2_000_000_000;
const paper = makePaper({ releaseTime: T });
const centers = [{ address: CENTER_A, publicKey: publicKeyPem(), endpoint: "https://center-a.example.org/receive-share", authorized: true }];
const Q = { fromBlock: 0, pageSize: 2000 };

async function openPaper(user, api, account = OWNER) {
  render(<OwnerView api={api} account={account} queryOpts={Q} />);
  await user.click(await screen.findByRole("button", { name: "Select" }));
  await screen.findByText("Center selection for the selected paper");
}

describe("B2 owner view", () => {
  it("states that papers are created only by scripts/owner.js and shows the command", async () => {
    const api = makeApi(vi, { papers: [paper], centers });
    render(<OwnerView api={api} account={OWNER} queryOpts={Q} />);
    expect(await screen.findByText(/never creates papers/)).toBeInTheDocument();
    expect(screen.getByText(/node scripts\/owner\.js/)).toBeInTheDocument();
  });

  it("before T, as owner: authorize form and revoke are enabled", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T - 3600 });
    await openPaper(user, api);
    expect(screen.getByRole("button", { name: /Review authorizeCenter/ })).toBeEnabled();
    expect(screen.getByRole("button", { name: /Revoke/ })).toBeEnabled();
    expect(screen.queryByTestId("manage-disabled-reason")).toBeNull();
  });

  it("at T (chain time): controls disabled and the explanation is shown", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T });
    await openPaper(user, api);
    expect(screen.getByRole("button", { name: /Review authorizeCenter/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Revoke/ })).toBeDisabled();
    expect(screen.getByTestId("manage-disabled-reason")).toHaveTextContent(/Release time T has been reached/);
  });

  it("not the paper's owner: the paper list is filtered and a direct detail view stays disabled", async () => {
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T - 3600 });
    render(<OwnerView api={api} account={OTHER} queryOpts={Q} />);
    expect(await screen.findByText(/No paper registered by this account/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Review authorizeCenter/ })).toBeNull();
  });

  it("invalid inputs are rejected before any transaction is prepared", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T - 3600 });
    await openPaper(user, api);
    await user.type(screen.getByLabelText(/Center address/), "0x1234");
    await user.type(screen.getByLabelText(/Endpoint URL/), "http://center.example.org");
    await user.click(screen.getByRole("button", { name: /Review authorizeCenter/ }));
    expect(screen.getAllByRole("alert").length).toBeGreaterThanOrEqual(3);
    expect(api.prepare).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("authorize requires explicit confirmation; nothing is sent before it; the receipt is shown", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T - 3600 });
    await openPaper(user, api);
    const newCenter = addr(0x3003);
    await user.type(screen.getByLabelText(/Center address/), newCenter);
    await user.click(screen.getByLabelText(/Center public key/));
    await user.paste(publicKeyPem());
    await user.type(screen.getByLabelText(/Endpoint URL/), "https://center-c.example.org/receive-share");
    await user.click(screen.getByRole("button", { name: /Review authorizeCenter/ }));

    const dialog = await screen.findByRole("dialog");
    expect(screen.getByTestId("tx-fn")).toHaveTextContent("authorizeCenter");
    expect(dialog).toHaveTextContent(newCenter);
    await waitFor(() => expect(screen.getByTestId("tx-gas")).toHaveTextContent("123456 gas"));
    const sendBtn = screen.getByRole("button", { name: "Send transaction" });
    expect(sendBtn).toBeDisabled();
    expect(api.send).not.toHaveBeenCalled();

    await user.click(screen.getByRole("checkbox", { name: /checked the function/ }));
    expect(sendBtn).toBeEnabled();
    await user.click(sendBtn);
    expect(api.send).toHaveBeenCalledTimes(1);
    expect(api.send.mock.calls[0][0]).toBe("authorizeCenter");
    expect(api.send.mock.calls[0][1][1]).toBe(newCenter);
    expect(await screen.findByTestId("tx-receipt")).toHaveTextContent("0xreceipt");
  });

  it("a revert found by gas estimation is shown and sending stays disabled", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T - 3600 });
    api.prepare.mockResolvedValueOnce({ fn: "revokeCenter", args: [], gasEstimate: null, estimateError: "ChronoSeal: releaseTime already reached" });
    await openPaper(user, api);
    await user.click(screen.getByRole("button", { name: /Revoke/ }));
    expect(await screen.findByText("ChronoSeal: releaseTime already reached")).toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: /checked the function/ }));
    expect(screen.getByRole("button", { name: "Send transaction" })).toBeDisabled();
    expect(api.send).not.toHaveBeenCalled();
  });

  it("a failed send shows the revert reason", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T - 3600 });
    api.send.mockResolvedValueOnce({ ok: false, error: "ChronoSeal: caller is not paper owner" });
    await openPaper(user, api);
    await user.click(screen.getByRole("button", { name: /Revoke/ }));
    await waitFor(() => expect(screen.getByTestId("tx-gas")).toHaveTextContent("gas"));
    await user.click(screen.getByRole("checkbox", { name: /checked the function/ }));
    await user.click(screen.getByRole("button", { name: "Send transaction" }));
    expect(await screen.findByTestId("tx-error")).toHaveTextContent("caller is not paper owner");
  });

  it("shows chain time and the browser clock, both labelled", async () => {
    const user = userEvent.setup();
    const api = makeApi(vi, { papers: [paper], centers, clockTs: T - 3600 });
    await openPaper(user, api);
    expect(screen.getByText(/chain time, used for decisions/)).toBeInTheDocument();
    expect(screen.getByText(/Browser clock \(reference only, never used for decisions\)/)).toBeInTheDocument();
    expect(screen.getByTestId("chain-time")).toHaveTextContent(String(T - 3600));
  });
});
