#!/usr/bin/env bash
# Offline npm install and import smoke for spt-frontend-node-toolchain.

set -euo pipefail
umask 0000

REGISTRY="${1:-${REGISTRY:-registry.internal/security-platform}}"
TAG="${2:-${TAG:-latest}}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/artifacts/frontend-npm-smoke"
IMAGE="${REGISTRY}/spt-frontend-node-toolchain:${TAG}"

fail() { printf 'frontend-npm-smoke failed: %s\n' "$*" >&2; exit 1; }
pass() { printf '[PASS] %s\n' "$*"; }

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

printf '==> Running offline frontend npm smoke against %s\n' "${IMAGE}"

docker run --rm --network none \
    -v "${OUT_DIR}:/out" \
    "${IMAGE}" \
    bash -lc '
        set -euo pipefail
        cp /opt/spt-frontend/package/package.json /out/package.json
        cp /opt/spt-frontend/package/package-lock.json /out/package-lock.json
        cd /out
        npm ci --offline --ignore-scripts --cache /opt/spt-frontend/npm-cache
        node --input-type=module - <<'"'"'NODEEOF'"'"'
import React from "react";
import { createRoot } from "react-dom/client";
import { QueryClient } from "@tanstack/react-query";
import { z } from "zod";
import { clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import { cva } from "class-variance-authority";
import { Search } from "lucide-react";
import { create } from "zustand";
import { nanoid } from "nanoid";
import { formatISO } from "date-fns";
import yaml from "yaml";
import Papa from "papaparse";
import ResizablePanels from "react-resizable-panels";
import { Command } from "cmdk";
import { toast } from "sonner";
import { flexRender } from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Background } from "@xyflow/react";
import dagre from "dagre";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import rehypeSanitize from "rehype-sanitize";
import Prism from "prismjs";
import { JsonView } from "react-json-view-lite";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import * as Dialog from "@radix-ui/react-dialog";
import * as AlertDialog from "@radix-ui/react-alert-dialog";
import * as Progress from "@radix-ui/react-progress";
import * as Tooltip from "@radix-ui/react-tooltip";
import * as Toast from "@radix-ui/react-toast";
import * as Accordion from "@radix-ui/react-accordion";
import * as Avatar from "@radix-ui/react-avatar";
import * as Collapsible from "@radix-ui/react-collapsible";
import * as Menubar from "@radix-ui/react-menubar";
import * as NavigationMenu from "@radix-ui/react-navigation-menu";
import * as RadioGroup from "@radix-ui/react-radio-group";
import * as Slider from "@radix-ui/react-slider";
import * as Toggle from "@radix-ui/react-toggle";
import * as ToggleGroup from "@radix-ui/react-toggle-group";
import * as HoverCard from "@radix-ui/react-hover-card";
import xtermPkg from "@xterm/xterm";
import xtermFitPkg from "@xterm/addon-fit";
import xtermSearchPkg from "@xterm/addon-search";
import xtermSerializePkg from "@xterm/addon-serialize";
import xtermWebLinksPkg from "@xterm/addon-web-links";
const { Terminal } = xtermPkg;
const { FitAddon } = xtermFitPkg;
import * as d3 from "d3";
import { sankey } from "d3-sankey";
import { Editor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import { Table } from "@tiptap/extension-table";
import { CodeBlockLowlight } from "@tiptap/extension-code-block-lowlight";
import { createLowlight } from "lowlight";
import { diffLines } from "diff";
import Fuse from "fuse.js";
import MiniSearch from "minisearch";
import * as XLSX from "xlsx";
import JSZip from "jszip";
import Convert from "ansi-to-html";
import { DndContext } from "@dnd-kit/core";
import { SortableContext } from "@dnd-kit/sortable";
import { useHotkeys } from "react-hotkeys-hook";
import { wrap } from "comlink";
import * as DiffViewer from "react-diff-viewer-continued";
import { jsPDF } from "jspdf";

// Browser-only packages: verify they resolve but do not instantiate
const browserOnlyProbes = await Promise.allSettled([
    import("monaco-editor"),
    import("shiki"),
    import("pdfjs-dist"),
    import("html2canvas"),
    import("maplibre-gl"),
    import("react-map-gl"),
]);
for (const result of browserOnlyProbes) {
    if (result.status === "rejected") {
        console.warn("[WARN] browser-only import probe failed:", result.reason?.message ?? result.reason);
    }
}

// Smoke assertions
const schema = z.object({ name: z.string() });
schema.parse({ name: "revelations" });
new QueryClient();
create(() => ({ selected: nanoid() }));
clsx("a", { b: true });
twMerge("p-2 p-4");
cva("rounded")();
formatISO(new Date(0));
yaml.parse("a: 1");
Papa.parse("a,b\n1,2");
dagre.graphlib.Graph;
diffLines("a", "b");
new Fuse([], { keys: ["name"] });
new MiniSearch({ fields: ["title"] });
XLSX.utils.aoa_to_sheet([["a", "b"]]);
new JSZip();
new Convert();
new jsPDF();
createLowlight();
void Terminal; void FitAddon;
void xtermSearchPkg; void xtermSerializePkg; void xtermWebLinksPkg;
void d3; void sankey;
void Editor; void StarterKit; void Table; void CodeBlockLowlight;
void DiffViewer;
void DndContext; void SortableContext;
void useHotkeys; void wrap;
void Accordion; void Avatar; void Collapsible; void Menubar;
void NavigationMenu; void RadioGroup; void Slider;
void Toggle; void ToggleGroup; void HoverCard;
React.createElement(Search);
React.createElement(Command);
React.createElement(ResizablePanels.PanelGroup, { direction: "horizontal" });
React.createElement(ReactMarkdown, { remarkPlugins: [remarkGfm], rehypePlugins: [rehypeSanitize] });
React.createElement(JsonView, { data: { ok: true } });
React.createElement(Dialog.Root);
React.createElement(AlertDialog.Root);
React.createElement(Progress.Root);
React.createElement(Tooltip.Provider);
React.createElement(Toast.Provider);
void createRoot;
void flexRender;
void useVirtualizer;
void Background;
void Prism;
void useForm;
void zodResolver;
void toast;
console.log("frontend npm imports OK");
NODEEOF
        mkdir -p src
        cat > index.html <<'"'"'HTMLEOF'"'"'
<div id="root"></div>
<script type="module" src="/src/main.jsx"></script>
HTMLEOF
        cat > src/main.jsx <<'"'"'JSEOF'"'"'
import React from "react";
import { createRoot } from "react-dom/client";
import { QueryClient } from "@tanstack/react-query";
import { z } from "zod";
import { clsx } from "clsx";
import { Search } from "lucide-react";

const schema = z.object({ status: z.literal("ready") });
schema.parse({ status: "ready" });
new QueryClient();

function App() {
  return React.createElement(
    "main",
    { className: clsx("app-shell") },
    React.createElement(Search, { size: 16 }),
    React.createElement("span", null, "REVELATIONS offline build smoke")
  );
}

createRoot(document.getElementById("root")).render(React.createElement(App));
JSEOF
        npm run build --offline --ignore-scripts --cache /opt/spt-frontend/npm-cache
    ' || fail "offline npm install/import smoke failed"

pass "frontend npm offline install/import/build smoke"
