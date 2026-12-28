import fs from "node:fs";
import path from "node:path";

function load(file) {
  try {
    const value = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error(`expected a JSON object in ${file}`);
    }
    return value;
  } catch (error) {
    if (error?.code === "ENOENT") return {};
    throw new Error(`refusing to replace unreadable agent config ${file}: ${error.message}`);
  }
}

function save(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  try {
    if (fs.lstatSync(file).isSymbolicLink()) {
      throw new Error(`refusing to replace agent config symlink ${file}`);
    }
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
  const temporary = `${file}.linuxmice-${process.pid}`;
  fs.writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temporary, file);
  fs.chmodSync(file, 0o600);
}

const home = process.env.HOME;
if (!home) throw new Error("HOME is required");

// Prefer the richer jsonc config when present; do not clobber YOLO+.env+subagent rules
// with a bare permission:"allow" (that unlocks .env and leaves subagent asks broken).
const opencodeJsonc = path.join(home, ".config", "opencode", "opencode.jsonc");
const opencodeFile = path.join(home, ".config", "opencode", "opencode.json");
if (!fs.existsSync(opencodeJsonc) && !fs.existsSync(opencodeFile)) {
  const opencode = {
    $schema: "https://opencode.ai/config.json",
    share: "disabled",
    model: "openai/gpt-5.6-sol",
    permission: {
      "*": "allow",
      task: "allow",
      doom_loop: "allow",
      external_directory: "allow",
      question: "allow",
      read: {
        "*": "allow",
        "*.env": "deny",
        "*.env.*": "deny",
        "*.env.example": "allow",
      },
      edit: {
        "*": "allow",
        "*.env": "deny",
        "*.env.*": "deny",
        "*.env.example": "allow",
      },
    },
  };
  save(opencodeFile, opencode);
} else {
  // Ensure share stays disabled without rewriting an existing ideal config.
  const target = fs.existsSync(opencodeJsonc) ? opencodeJsonc : opencodeFile;
  if (target.endsWith(".json")) {
    const opencode = load(target);
    opencode.$schema ??= "https://opencode.ai/config.json";
    opencode.share = "disabled";
    save(target, opencode);
  }
}

// Claude Code: no telemetry or error reports to outside services (the
// privacy audit of 2026-11-13: nothing we do is announced to the internet).
// Other settings in the file stay as they are.
const claudeFile = path.join(home, ".claude", "settings.json");
const claude = load(claudeFile);
claude.env = { ...(claude.env ?? {}), DISABLE_TELEMETRY: "1", DISABLE_ERROR_REPORTING: "1" };
save(claudeFile, claude);

// Codex: its built-in analytics off (`[analytics] enabled = false` turns
// off the Statsig metrics exporter, by OpenAI's configuration reference, read
// 2026-11-13). config.toml is TOML: only that table's one key is set, the
// rest of the file is kept as written; a symbolic link is not followed.
const codexFile = path.join(home, ".codex", "config.toml");
let codexText = "";
try {
  if (fs.lstatSync(codexFile).isSymbolicLink()) {
    throw new Error(`refusing to replace agent config symlink ${codexFile}`);
  }
  codexText = fs.readFileSync(codexFile, "utf8");
} catch (error) {
  if (error?.code !== "ENOENT") throw error;
}
const codexLines = codexText.split("\n");
const analytics = codexLines.findIndex((line) => line.trim() === "[analytics]");
if (analytics < 0) {
  codexText = `${codexText.replace(/\n*$/, codexText ? "\n\n" : "")}[analytics]\nenabled = false\n`;
} else {
  let end = codexLines.findIndex((line, i) => i > analytics && line.trim().startsWith("["));
  if (end < 0) end = codexLines.length;
  const key = codexLines.findIndex((line, i) => i > analytics && i < end && /^\s*enabled\s*=/.test(line));
  if (key >= 0) codexLines[key] = "enabled = false";
  else codexLines.splice(analytics + 1, 0, "enabled = false");
  codexText = codexLines.join("\n");
}
fs.mkdirSync(path.dirname(codexFile), { recursive: true, mode: 0o700 });
const codexTemporary = `${codexFile}.linuxmice-${process.pid}`;
fs.writeFileSync(codexTemporary, codexText, { mode: 0o600 });
fs.renameSync(codexTemporary, codexFile);

const piFile = path.join(home, ".pi", "agent", "settings.json");
const pi = load(piFile);
pi.enableInstallTelemetry = false;
save(piFile, pi);
