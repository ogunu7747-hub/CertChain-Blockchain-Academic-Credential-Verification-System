import { NextRequest, NextResponse } from 'next/server';
import { getServiceRoleClient } from '@/lib/serverAuth';
import { authorizeCronRequest } from '@/lib/cronAuth';
import { captureException, structuredLog, recordMetric } from '@/lib/debug';
import { getRpcClient } from '@/lib/contractReads';
import { getConfiguredContractId } from '@/lib/runtimeConfig';

export const dynamic = 'force-dynamic';

/**
 * TTL Keeper — Credential on-chain bump cron (Issue #281)
 *
 * Soroban persistent entries expire unless their TTL is extended. The
 * contract exposes a permissionless `bump_credential` entrypoint, but
 * nothing was scheduled to call it. A credential that is never verified
 * for ~1 year silently expires and stops verifying — the most
 * product-damaging failure possible.
 *
 * This cron:
 *   1. Reads a page of credential token IDs from the Supabase index,
 *      continuing from a persisted cursor so successive runs cover the
 *      whole set (Issue #137).
 *   2. For each, calls bump_credential on-chain (idempotent; no-op when
 *      TTL is already healthy per PERSISTENT_THRESHOLD).
 *   3. Records a per-run summary (count bumped, count failed, duration,
 *      coverage: processed + remaining).
 *   4. Returns a structured response that the admin dashboard can surface.
 *
 * Scheduled in vercel.json. Calls are authorized via CRON_SECRET.
 *
 * Fee account: the keeper account must be funded with XLM to cover the
 * Soroban transaction fees. Monitor KEEPER_ACCOUNT_MIN_BALANCE_XLM; page
 * on-call when it falls below the threshold.
 */

// How many credentials to bump in a single cron run (page size).
// Adjust based on Vercel function timeout limits (default: 60 s for Hobby,
// 300 s for Pro). Each bump_credential call is a cheap Soroban read+write.
const BATCH_LIMIT = 500;

// Minimum remaining ledgers that triggers a bump call (≈ 6 months, matching
// the PERSISTENT_THRESHOLD constant in the contract).
const TTL_THRESHOLD_LEDGERS = 3_110_400; // ~6 months @ 5 s/ledger

// Minimum XLM balance for the keeper fee account. Alert when below this.
const KEEPER_MIN_BALANCE_XLM = 5;

// Supabase table + key used to persist the keyset cursor across invocations.
const CURSOR_TABLE = 'ttl_keeper_cursor';
const CURSOR_ROW_ID = 'default';

interface KeeperRunSummary {
    runId: string;
    totalCredentials: number;
    bumpAttempted: number;
    bumpSucceeded: number;
    bumpFailed: number;
    bumpSkipped: number;  // TTL already healthy
    minRemainingTtlLedgers: number | null;
    keeperBalanceXlm: number | null;
    lowBalance: boolean;
    durationMs: number;
    failedTokenIds: string[];
    // Coverage (Issue #137): keyset pagination across invocations.
    cursorStart: string | null;
    cursorEnd: string | null;
    processedThisRun: number;
    remainingAfterRun: number;
    wrapped: boolean;
}

async function getKeeperBalance(): Promise<number | null> {
    try {
        const horizonUrl = process.env.NEXT_PUBLIC_HORIZON_URL ?? 'https://horizon-testnet.stellar.org';
        const keeperAccount = process.env.TTL_KEEPER_ACCOUNT_PUBLIC;
        if (!keeperAccount) return null;

        const response = await fetch(`${horizonUrl}/accounts/${keeperAccount}`);
        if (!response.ok) return null;

        const data = await response.json() as { balances?: Array<{ asset_type: string; balance: string }> };
        const native = data.balances?.find((b) => b.asset_type === 'native');
        return native ? parseFloat(native.balance) : null;
    } catch {
        return null;
    }
}

/**
 * Read the live-until ledger of a credential's persistent entry via
 * getLedgerEntries, and return the remaining TTL in ledgers. Returns null
 * when the entry cannot be read (e.g. missing or RPC error).
 */
async function getRemainingTtlLedgers(tokenId: string): Promise<number | null> {
    try {
        const rpc = getRpcClient();
        const contractId = getConfiguredContractId('CREDENTIAL_NFT');
        const { rpc: StellarRpc, Contract, nativeToScVal, xdr } = await import('@stellar/stellar-sdk');

        const server = new StellarRpc.Server(rpc.serverURL.toString());
        const contract = new Contract(contractId);
        const key = xdr.ScVal.scvLedgerKeyContractData({
            contract: contract.address().toScAddress(),
            key: nativeToScVal(BigInt(tokenId), { type: 'u64' }),
            durability: xdr.ContractDataDurability.persistent(),
        });

        const response = await server.getLedgerEntries(key);
        const entry = response.entries?.[0];
        if (!entry) return null;

        const latestLedger = response.latestLedger;
        const liveUntil = entry.liveUntilLedgerSeq;
        if (latestLedger == null || liveUntil == null) return null;

        return Math.max(0, liveUntil - latestLedger);
    } catch {
        return null;
    }
}

async function bumpCredentialOnChain(tokenId: string): Promise<{ success: boolean; ttlLedgers: number | null }> {
    try {
        const rpc = getRpcClient();
        const contractId = getConfiguredContractId('CREDENTIAL_NFT');
        const keeperSecret = process.env.TTL_KEEPER_ACCOUNT_SECRET;

        if (!keeperSecret) {
            // No keeper account configured — cannot submit on-chain bump.
            return { success: false, ttlLedgers: null };
        }

        // bump_credential is permissionless — any funded account can call it.
        // It calls extend_credential_ttl internally; it is a no-op (succeeds
        // without writing) when the TTL is already above PERSISTENT_THRESHOLD.
        const { rpc: StellarRpc, TransactionBuilder, Networks, BASE_FEE, Keypair, Contract, nativeToScVal } = await import('@stellar/stellar-sdk');

        const keypair = Keypair.fromSecret(keeperSecret);
        const server = new StellarRpc.Server(rpc.serverURL.toString());
        const account = await server.getAccount(keypair.publicKey());

        const contract = new Contract(contractId);
        const networkPassphrase = process.env.NEXT_PUBLIC_NETWORK_PASSPHRASE ?? Networks.TESTNET;

        const tx = new TransactionBuilder(account, {
            fee: BASE_FEE,
            networkPassphrase,
        })
            .addOperation(contract.call('bump_credential', nativeToScVal(BigInt(tokenId), { type: 'u64' })))
            .setTimeout(30)
            .build();

        const sim = await server.simulateTransaction(tx);
        if (StellarRpc.Api.isSimulationError(sim)) {
            return { success: false, ttlLedgers: null };
        }

        const prepared = StellarRpc.assembleTransaction(tx, sim).build();
        prepared.sign(keypair);

        const result = await server.sendTransaction(prepared);
        if (result.status === 'ERROR') {
            return { success: false, ttlLedgers: null };
        }

        // Poll for completion
        let getResult = await server.getTransaction(result.hash);
        let attempts = 0;
        while (getResult.status === StellarRpc.Api.GetTransactionStatus.NOT_FOUND && attempts < 10) {
            await new Promise((r) => setTimeout(r, 2000));
            getResult = await server.getTransaction(result.hash);
            attempts++;
        }

        const succeeded = getResult.status === StellarRpc.Api.GetTransactionStatus.SUCCESS;
        return { success: succeeded, ttlLedgers: null };
    } catch {
        return { success: false, ttlLedgers: null };
    }
}

/**
 * Read the persisted keyset cursor (last token_id processed). Returns null
 * when no cursor has been recorded yet (start from the beginning).
 */
async function readCursor(supabase: ReturnType<typeof getServiceRoleClient>): Promise<string | null> {
    try {
        const { data, error } = await supabase
            .from(CURSOR_TABLE)
            .select('last_token_id')
            .eq('id', CURSOR_ROW_ID)
            .maybeSingle();
        if (error || !data) return null;
        const value = (data as { last_token_id?: string | null }).last_token_id;
        return value != null ? String(value) : null;
    } catch {
        return null;
    }
}

/**
 * Persist the keyset cursor so the next invocation continues where this one
 * left off. Best-effort: a failure here only means the next run restarts
 * from the beginning, which is safe (bumps are idempotent).
 */
async function writeCursor(
    supabase: ReturnType<typeof getServiceRoleClient>,
    lastTokenId: string | null,
): Promise<void> {
    try {
        await supabase
            .from(CURSOR_TABLE)
            .upsert(
                { id: CURSOR_ROW_ID, last_token_id: lastTokenId, updated_at: new Date().toISOString() },
                { onConflict: 'id' },
            );
    } catch {
        // Best-effort; see doc comment.
    }
}

export async function GET(request: NextRequest) {
    const startMs = Date.now();
    const runId = crypto.randomUUID();
    const requestId = request.headers.get('x-request-id') || runId;

    const auth = authorizeCronRequest(request);
    if (!auth.ok) {
        structuredLog('WARN', 'Rejected cron invocation of TTL keeper', requestId, {
            status: auth.status,
        });
        return NextResponse.json({ success: false, error: auth.error }, { status: auth.status });
    }

    const supabase = getServiceRoleClient();

    if (!process.env.TTL_KEEPER_ACCOUNT_SECRET) {
        structuredLog('WARN', 'TTL keeper skipped: no keeper account configured', requestId);
        // Record the failed run before returning so admin stats surface it.
        await supabase.from('cron_run_log').insert({
            job_name: 'ttl-keeper',
            run_id: runId,
            status: 'failed',
            summary: { error: 'TTL_KEEPER_ACCOUNT_SECRET not configured', durationMs: Date.now() - startMs },
        });
        return NextResponse.json({
            success: false,
            error: 'TTL_KEEPER_ACCOUNT_SECRET not configured',
        }, { status: 503 });
    }
    const cursorStart = await readCursor(supabase);

    // Fetch a page of credential token IDs, continuing from the cursor.
    let query = supabase
        .from('credentials')
        .select('token_id')
        .order('token_id', { ascending: true })
        .limit(BATCH_LIMIT);
    if (cursorStart != null) {
        query = query.gt('token_id', cursorStart);
    }

    const { data: rows, error: fetchError } = await query;
    if (fetchError) {
        captureException(fetchError, { runId, phase: 'fetch-credentials' });
        return NextResponse.json({ success: false, error: 'Failed to read credentials' }, { status: 500 });
    }

    const tokenIds = (rows ?? [])
        .map((r) => (r as { token_id?: string | number | null }).token_id)
        .filter((v): v is string | number => v != null)
        .map((v) => String(v));

    let bumpAttempted = 0;
    let bumpSucceeded = 0;
    let bumpFailed = 0;
    let bumpSkipped = 0;
    let minRemainingTtlLedgers: number | null = null;
    const failedTokenIds: string[] = [];

    for (const tokenId of tokenIds) {
        // Read the current remaining TTL so the summary can report how close
        // credentials are to archival (Issue #139).
        const remaining = await getRemainingTtlLedgers(tokenId);
        if (remaining != null) {
            minRemainingTtlLedgers = minRemainingTtlLedgers == null
                ? remaining
                : Math.min(minRemainingTtlLedgers, remaining);
        }

        // Skip the on-chain call when TTL is already healthy.
        if (remaining != null && remaining >= TTL_THRESHOLD_LEDGERS) {
            bumpSkipped++;
            continue;
        }

        bumpAttempted++;
        const { success } = await bumpCredentialOnChain(tokenId);
        if (success) {
            bumpSucceeded++;
        } else {
            bumpFailed++;
            failedTokenIds.push(tokenId);
        }
    }

    const cursorEnd = tokenIds.length > 0 ? tokenIds[tokenIds.length - 1] : cursorStart;
    const wrapped = tokenIds.length < BATCH_LIMIT;
    await writeCursor(supabase, wrapped ? null : cursorEnd);

    const keeperBalanceXlm = await getKeeperBalance();
    const lowBalance = keeperBalanceXlm != null && keeperBalanceXlm < KEEPER_MIN_BALANCE_XLM;

    // Alert when the minimum remaining TTL is below the documented threshold.
    const lowTtl = minRemainingTtlLedgers != null && minRemainingTtlLedgers < TTL_THRESHOLD_LEDGERS;
    if (lowTtl) {
        structuredLog('WARN', 'TTL keeper: credentials below archival threshold', requestId, {
            runId,
            minRemainingTtlLedgers,
            thresholdLedgers: TTL_THRESHOLD_LEDGERS,
        });
        recordMetric('ttl_keeper.low_ttl', 1, { runId });
    }
    if (lowBalance) {
        structuredLog('WARN', 'TTL keeper: fee account balance below threshold', requestId, {
            runId,
            keeperBalanceXlm,
            thresholdXlm: KEEPER_MIN_BALANCE_XLM,
        });
    }

    const summary: KeeperRunSummary = {
        runId,
        totalCredentials: tokenIds.length,
        bumpAttempted,
        bumpSucceeded,
        bumpFailed,
        bumpSkipped,
        minRemainingTtlLedgers,
        keeperBalanceXlm,
        lowBalance,
        durationMs: Date.now() - startMs,
        failedTokenIds,
        cursorStart,
        cursorEnd,
        processedThisRun: tokenIds.length,
        remainingAfterRun: wrapped ? 0 : -1,
        wrapped,
    };

    // Classify the run:
    //   'failed'    — every attempted bump failed (total outage)
    //   'partial'   — some bumps succeeded, some failed
    //   'succeeded' — all attempted bumps succeeded (or nothing needed bumping)
    const runStatus: 'succeeded' | 'partial' | 'failed' =
        bumpAttempted > 0 && bumpFailed === bumpAttempted
            ? 'failed'
            : bumpFailed > 0
            ? 'partial'
            : 'succeeded';

    // Persist the run so admin stats can surface it without polling cron logs.
    const { error: logError } = await supabase.from('cron_run_log').insert({
        job_name: 'ttl-keeper',
        run_id: runId,
        status: runStatus,
        summary,
    });
    if (logError) {
        // A logging failure is not a reason to report the keeper as broken, but
        // it means admin stats will show stale data — log it clearly.
        structuredLog('ERROR', 'TTL keeper: failed to write cron_run_log', requestId, {
            runId,
            error: logError,
        });
    }

    structuredLog('INFO', 'TTL keeper run complete', requestId, {
        runId,
        runStatus,
        bumpAttempted,
        bumpSucceeded,
        bumpFailed,
        bumpSkipped,
        minRemainingTtlLedgers,
        lowTtl,
        lowBalance,
        durationMs: summary.durationMs,
    });

    return NextResponse.json({ success: true, summary, runStatus, alert: lowTtl || lowBalance });
}
