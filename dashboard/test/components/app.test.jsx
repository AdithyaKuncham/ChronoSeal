import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "../../src/App.jsx";
import { addr, makeApi, OWNER } from "../helpers/fixtures.js";

const CONTRACT = addr(0x9999);

function services({ chainId = 31337, roles = {}, apiOverrides } = {}) {
  const api = { ...makeApi(vi, { roles }), ...(apiOverrides || {}) };
  return {
    api,
    s: {
      hasWallet: () => true,
      connect: vi.fn(async () => ({ provider: {}, signer: {}, account: OWNER, chainId })),
      createApi: vi.fn(() => api),
    },
  };
}

async function connect(user) {
  const input = screen.getByLabelText(/ChronoSeal contract address/i);
  await user.clear(input);
  await user.type(input, CONTRACT);
  await user.click(screen.getByRole("button", { name: /Connect wallet/i }));
}

beforeEach(() => window.localStorage.clear());

describe("B1 app shell: wallet, network guard, role tabs", () => {
  it("refuses a chain that is not 31337 and builds no data layer", async () => {
    const user = userEvent.setup();
    const { s } = services({ chainId: 1, roles: { owner: true } });
    render(<App services={s} />);
    await connect(user);
    expect(await screen.findByTestId("wrong-chain")).toHaveTextContent("chain id 1");
    expect(s.createApi).not.toHaveBeenCalled();
    expect(screen.queryByRole("tablist")).toBeNull();
  });

  it("the unsafe network switch (default off) allows another chain and shows a warning", async () => {
    const user = userEvent.setup();
    const { s } = services({ chainId: 1, roles: { auditor: true } });
    render(<App services={s} />);
    expect(screen.getByRole("checkbox", { name: /Unsafe network/i })).not.toBeChecked();
    await user.click(screen.getByRole("checkbox", { name: /Unsafe network/i }));
    await connect(user);
    expect(await screen.findByText(/Unsafe network switch is on/)).toBeInTheDocument();
    expect(await screen.findByRole("tab", { name: "Auditor" })).toBeInTheDocument();
  });

  it("shows chain id, contract address and one tab per held role", async () => {
    const user = userEvent.setup();
    const { s } = services({ roles: { admin: true, owner: true, auditor: true } });
    render(<App services={s} />);
    await connect(user);
    expect(await screen.findByTestId("chain-id")).toHaveTextContent("31337");
    expect(screen.getByTestId("contract-address")).toHaveTextContent(CONTRACT);
    const tabs = await screen.findAllByRole("tab");
    expect(tabs.map((t) => t.textContent)).toEqual(["Admin", "Owner", "Auditor"]);
  });

  it("an account with no role sees a notice and no views", async () => {
    const user = userEvent.setup();
    const { s } = services({ roles: {} });
    render(<App services={s} />);
    await connect(user);
    expect(await screen.findByText(/No ChronoSeal role/)).toBeInTheDocument();
    expect(screen.queryByRole("tab")).toBeNull();
  });

  it("stores only the contract address and start block in localStorage", async () => {
    const user = userEvent.setup();
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    const { s } = services({ roles: { owner: true } });
    render(<App services={s} />);
    await connect(user);
    await screen.findAllByRole("tab");
    const keys = setItem.mock.calls.map((c) => c[0]);
    expect(new Set(keys)).toEqual(new Set(["chronoseal.dashboard.contractAddress", "chronoseal.dashboard.startBlock"]));
    setItem.mockRestore();
  });

  it("disables Connect until the contract address is valid", async () => {
    const { s } = services();
    render(<App services={s} />);
    expect(screen.getByRole("button", { name: /Connect wallet/i })).toBeDisabled();
  });

  it("a connect failure is shown as an error, not swallowed", async () => {
    const user = userEvent.setup();
    const { s } = services();
    s.connect.mockRejectedValueOnce(new Error("No injected wallet (such as MetaMask) was found in this browser."));
    render(<App services={s} />);
    await connect(user);
    expect(await screen.findByRole("alert")).toHaveTextContent(/No injected wallet/);
  });

  it("an auditor-only account sees no owner or admin controls and no send buttons", async () => {
    const user = userEvent.setup();
    const { s, api } = services({ roles: { auditor: true } });
    render(<App services={s} />);
    await connect(user);
    await waitFor(() => expect(api.timeline).toHaveBeenCalled());
    expect(screen.queryByRole("tab", { name: "Owner" })).toBeNull();
    expect(screen.queryByRole("tab", { name: "Admin" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Review|Revoke|Send transaction/i })).toBeNull();
  });
});
