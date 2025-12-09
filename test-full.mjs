import {
  Connection,
  PublicKey,
  Keypair,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
  SystemProgram,
} from "@solana/web3.js";
import fs from "fs";
import crypto from "crypto";
import BN from "bn.js";
import {
  getArciumEnv,
  getCompDefAccOffset,
  getArciumProgramId,
  buildFinalizeCompDefTx,
  RescueCipher,
  deserializeLE,
  getMXEPublicKey,
  getMXEAccAddress,
  getMempoolAccAddress,
  getCompDefAccAddress,
  getExecutingPoolAccAddress,
  getComputationAccAddress,
  getClusterAccAddress,
  getClockAccAddress,
  getFeePoolAccAddress,
  x25519,
  awaitComputationFinalization,
} from "@arcium-hq/client";

// Program IDs
const PROGRAM_ID = new PublicKey("AAMMzeB9QKpos3Z4SsdgDFoDuHc2D1o5WhPtY3TM5AwK");
const ARCIUM_PROGRAM_ID = getArciumProgramId();

// Load wallet
const walletPath = `${process.env.HOME}/.config/solana/id.json`;
const walletData = JSON.parse(fs.readFileSync(walletPath, "utf-8"));
const payer = Keypair.fromSecretKey(new Uint8Array(walletData));

const connection = new Connection("http://localhost:8899", "confirmed");

// Create a provider-like object with publicKey for buildFinalizeCompDefTx
const provider = {
  connection,
  publicKey: payer.publicKey,
  sendAndConfirm: async (tx, signers) => {
    return await sendAndConfirmTransaction(connection, tx, signers || [payer], { skipPreflight: true });
  }
};

// Get signer PDA for our program
function getSignerPda(programId) {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("SignerAccount")],
    programId
  );
}

async function initCompDef() {
  console.log("\n=== Initializing Computation Definition ===");

  const arciumEnv = getArciumEnv();
  const compDefOffset = Buffer.from(getCompDefAccOffset("add_together")).readUInt32LE(0);

  console.log("add_together offset:", compDefOffset);

  const mxeAccount = getMXEAccAddress(PROGRAM_ID);
  const compDefAccount = getCompDefAccAddress(PROGRAM_ID, compDefOffset);

  console.log("MXE Account:", mxeAccount.toBase58());
  console.log("CompDef Account:", compDefAccount.toBase58());

  // Read circuit weight to get cu_amount
  const weightData = JSON.parse(fs.readFileSync("build/add_together.weight", "utf-8"));
  const circuitLen = fs.statSync("build/add_together.arcis").size;

  console.log("Circuit length:", circuitLen);
  console.log("Circuit weight (ACUs):", weightData.weight);

  // Build instruction data for init_comp_def (instruction 0)
  // Format: [0] + circuit_len (u32) + cu_amount (u64)
  const data = Buffer.alloc(1 + 4 + 8);
  data.writeUInt8(0, 0); // instruction discriminator
  data.writeUInt32LE(circuitLen, 1);
  data.writeBigUInt64LE(BigInt(weightData.weight), 5);

  const instruction = new TransactionInstruction({
    keys: [
      { pubkey: payer.publicKey, isSigner: true, isWritable: true },
      { pubkey: mxeAccount, isSigner: false, isWritable: true },
      { pubkey: compDefAccount, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: ARCIUM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    programId: PROGRAM_ID,
    data,
  });

  try {
    const tx = new Transaction().add(instruction);
    tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    tx.feePayer = payer.publicKey;

    // Simulate first
    const simResult = await connection.simulateTransaction(tx, [payer]);
    if (simResult.value.err) {
      console.log("Simulation error:", simResult.value.err);
      console.log("Simulation logs:", simResult.value.logs);
      return false;
    }

    const sig = await sendAndConfirmTransaction(connection, tx, [payer], {
      skipPreflight: true,
    });
    console.log("Init CompDef Transaction:", sig);

    // Now finalize the comp def
    console.log("\nFinalizing computation definition...");
    const finalizeTx = await buildFinalizeCompDefTx(
      provider,
      compDefOffset,
      PROGRAM_ID,
    );

    const latestBlockhash = await connection.getLatestBlockhash();
    finalizeTx.recentBlockhash = latestBlockhash.blockhash;
    finalizeTx.lastValidBlockHeight = latestBlockhash.lastValidBlockHeight;
    finalizeTx.sign(payer);

    const finalizeSig = await connection.sendRawTransaction(finalizeTx.serialize());
    await connection.confirmTransaction(finalizeSig);
    console.log("Finalize Transaction:", finalizeSig);

    return true;
  } catch (e) {
    console.log("Init CompDef failed:", e.message);
    if (e.logs) {
      console.log("Logs:", e.logs.slice(-10));
    }
    return false;
  }
}

async function queueComputation() {
  console.log("\n=== Queuing Computation ===");

  const arciumEnv = getArciumEnv();
  const clusterOffset = arciumEnv.arciumClusterOffset;
  const compDefOffset = Buffer.from(getCompDefAccOffset("add_together")).readUInt32LE(0);

  // Get MXE public key for encryption
  console.log("Fetching MXE public key...");
  let mxePublicKey;
  for (let i = 0; i < 10; i++) {
    try {
      mxePublicKey = await getMXEPublicKey(provider, PROGRAM_ID);
      if (mxePublicKey) break;
    } catch (e) {
      console.log(`Attempt ${i + 1} failed, retrying...`);
      await new Promise(r => setTimeout(r, 1000));
    }
  }

  if (!mxePublicKey) {
    console.log("Failed to get MXE public key");
    return false;
  }

  console.log("MXE public key:", Buffer.from(mxePublicKey).toString("hex"));

  // Generate keypair for encryption
  const privateKey = x25519.utils.randomSecretKey();
  const publicKey = x25519.getPublicKey(privateKey);

  // Create shared secret and cipher
  const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
  const cipher = new RescueCipher(sharedSecret);

  // Values to add
  const val1 = BigInt(7);
  const val2 = BigInt(8);
  const plaintext = [val1, val2];

  console.log(`Encrypting values: ${val1} + ${val2}`);

  // Encrypt
  const nonce = crypto.randomBytes(16);
  const ciphertext = cipher.encrypt(plaintext, nonce);

  // Random computation offset
  const computationOffset = new BN(crypto.randomBytes(8), "hex");

  // Get all required accounts
  const [signerPda, signerBump] = getSignerPda(PROGRAM_ID);
  const computationAccount = getComputationAccAddress(clusterOffset, computationOffset);
  const mxeAccount = getMXEAccAddress(PROGRAM_ID);
  const execPool = getExecutingPoolAccAddress(clusterOffset);
  const mempool = getMempoolAccAddress(clusterOffset);
  const compDefAccount = getCompDefAccAddress(PROGRAM_ID, compDefOffset);
  const clusterAccount = getClusterAccAddress(clusterOffset);
  const poolAccount = getFeePoolAccAddress();
  const clockAccount = getClockAccAddress();

  console.log("Signer PDA:", signerPda.toBase58());
  console.log("Computation Account:", computationAccount.toBase58());

  // Build instruction data for queue_computation (instruction 1)
  // Format: [1] + computation_offset (u64) + ciphertext_0 (32) + ciphertext_1 (32) + pubkey (32) + nonce (u128)
  const data = Buffer.alloc(1 + 8 + 32 + 32 + 32 + 16);
  let offset = 0;

  data.writeUInt8(1, offset); offset += 1; // instruction discriminator
  computationOffset.toArrayLike(Buffer, "le", 8).copy(data, offset); offset += 8;
  Buffer.from(ciphertext[0]).copy(data, offset); offset += 32;
  Buffer.from(ciphertext[1]).copy(data, offset); offset += 32;
  Buffer.from(publicKey).copy(data, offset); offset += 32;
  nonce.copy(data, offset); offset += 16;

  const instruction = new TransactionInstruction({
    keys: [
      { pubkey: payer.publicKey, isSigner: true, isWritable: true },
      { pubkey: signerPda, isSigner: false, isWritable: true },
      { pubkey: computationAccount, isSigner: false, isWritable: true },
      { pubkey: mxeAccount, isSigner: false, isWritable: false },
      { pubkey: execPool, isSigner: false, isWritable: true },
      { pubkey: mempool, isSigner: false, isWritable: true },
      { pubkey: compDefAccount, isSigner: false, isWritable: false },
      { pubkey: clusterAccount, isSigner: false, isWritable: true },
      { pubkey: poolAccount, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: clockAccount, isSigner: false, isWritable: false },
      { pubkey: ARCIUM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    programId: PROGRAM_ID,
    data,
  });

  try {
    const tx = new Transaction().add(instruction);
    tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    tx.feePayer = payer.publicKey;

    // Simulate first to get logs
    console.log("Simulating transaction...");
    const simResult = await connection.simulateTransaction(tx, [payer]);
    if (simResult.value.err) {
      console.log("Simulation error:", simResult.value.err);
      console.log("Simulation logs:", simResult.value.logs);
      return false;
    }

    const sig = await sendAndConfirmTransaction(connection, tx, [payer], {
      skipPreflight: true,
    });
    console.log("Queue Computation Transaction:", sig);

    // Wait for computation to finalize
    console.log("\nWaiting for computation to finalize...");
    const finalizeSig = await awaitComputationFinalization(
      provider,
      computationOffset,
      PROGRAM_ID,
      "confirmed",
    );
    console.log("Computation finalized:", finalizeSig);

    // The result should be in a callback event
    console.log(`\nExpected result: ${val1} + ${val2} = ${val1 + val2}`);

    return true;
  } catch (e) {
    console.log("Queue Computation failed:", e.message);
    if (e.getLogs) {
      const logs = await e.getLogs();
      console.log("Logs:", logs);
    } else if (e.logs) {
      console.log("Logs:", e.logs);
    }
    return false;
  }
}

async function main() {
  console.log("=== Pinarc (Pinocchio + Arcium) Test ===");
  console.log("Program ID:", PROGRAM_ID.toBase58());
  console.log("Payer:", payer.publicKey.toBase58());

  const balance = await connection.getBalance(payer.publicKey);
  console.log("Balance:", balance / 1e9, "SOL");

  // Check comp def status
  const compDefOffset = Buffer.from(getCompDefAccOffset("add_together")).readUInt32LE(0);
  const compDefAccount = getCompDefAccAddress(PROGRAM_ID, compDefOffset);
  const compDefInfo = await connection.getAccountInfo(compDefAccount);

  if (!compDefInfo) {
    console.log("\nInitializing computation definition...");
    const success = await initCompDef();
    if (!success) {
      console.log("Failed to initialize computation definition");
      return;
    }
  } else {
    // Check if finalized - status byte at offset 8 (after discriminator)
    const status = compDefInfo.data[8];
    console.log("\nComputation definition exists, status:", status);

    if (status === 0) {
      // Not finalized, try to finalize
      console.log("Attempting to finalize computation definition...");
      try {
        const finalizeTx = await buildFinalizeCompDefTx(
          provider,
          compDefOffset,
          PROGRAM_ID,
        );

        const latestBlockhash = await connection.getLatestBlockhash();
        finalizeTx.recentBlockhash = latestBlockhash.blockhash;
        finalizeTx.lastValidBlockHeight = latestBlockhash.lastValidBlockHeight;
        finalizeTx.sign(payer);

        const finalizeSig = await connection.sendRawTransaction(finalizeTx.serialize());
        await connection.confirmTransaction(finalizeSig);
        console.log("Finalize Transaction:", finalizeSig);
      } catch (e) {
        console.log("Finalize error:", e.message);
        if (e.logs) console.log("Logs:", e.logs.slice(-5));
      }
    } else {
      console.log("Computation definition already finalized");
    }
  }

  // Queue a computation
  await queueComputation();
}

main().catch(console.error);
