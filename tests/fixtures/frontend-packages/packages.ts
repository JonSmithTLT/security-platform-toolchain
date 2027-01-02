// Every package that an app can import, so that "tsc" fails for one that has no types. .github/ci/check-react-app.sh runs it.
// packages.test.tsx loads them all, and fails for a package that this list leaves out.
import * as codemirrorLangCpp from "@codemirror/lang-cpp";
import * as codemirrorLanguage from "@codemirror/language";
import * as codemirrorLanguageData from "@codemirror/language-data";
import * as codemirrorMerge from "@codemirror/merge";
import * as codemirrorSearch from "@codemirror/search";
import * as codemirrorState from "@codemirror/state";
import * as codemirrorView from "@codemirror/view";
import * as hookformResolvers from "@hookform/resolvers";
import * as lezerHighlight from "@lezer/highlight";
import * as radixUiReactAlertDialog from "@radix-ui/react-alert-dialog";
import * as radixUiReactCheckbox from "@radix-ui/react-checkbox";
import * as radixUiReactContextMenu from "@radix-ui/react-context-menu";
import * as radixUiReactDialog from "@radix-ui/react-dialog";
import * as radixUiReactDropdownMenu from "@radix-ui/react-dropdown-menu";
import * as radixUiReactLabel from "@radix-ui/react-label";
import * as radixUiReactPopover from "@radix-ui/react-popover";
import * as radixUiReactProgress from "@radix-ui/react-progress";
import * as radixUiReactScrollArea from "@radix-ui/react-scroll-area";
import * as radixUiReactSelect from "@radix-ui/react-select";
import * as radixUiReactSeparator from "@radix-ui/react-separator";
import * as radixUiReactSlot from "@radix-ui/react-slot";
import * as radixUiReactSwitch from "@radix-ui/react-switch";
import * as radixUiReactTabs from "@radix-ui/react-tabs";
import * as radixUiReactToast from "@radix-ui/react-toast";
import * as radixUiReactTooltip from "@radix-ui/react-tooltip";
import * as tanstackReactQuery from "@tanstack/react-query";
import * as tanstackReactTable from "@tanstack/react-table";
import * as tanstackReactVirtual from "@tanstack/react-virtual";
import * as tiptapExtensionList from "@tiptap/extension-list";
import * as tiptapExtensionTable from "@tiptap/extension-table";
import * as tiptapMarkdown from "@tiptap/markdown";
import * as tiptapPm from "@tiptap/pm/state";
import * as tiptapReact from "@tiptap/react";
import * as tiptapStarterKit from "@tiptap/starter-kit";
import * as xyflowReact from "@xyflow/react";
import * as classVarianceAuthority from "class-variance-authority";
import * as clsx from "clsx";
import * as cmdk from "cmdk";
import * as dagre from "dagre";
import * as dateFns from "date-fns";
import * as elkjs from "elkjs/lib/elk-api.js";
import * as fileSaver from "file-saver";
import * as lucideReact from "lucide-react";
import * as msw from "msw";
import * as nanoid from "nanoid";
import * as openapiFetch from "openapi-fetch";
import * as papaparse from "papaparse";
import * as prismjs from "prismjs";
import * as react from "react";
import * as reactDayPicker from "react-day-picker";
import * as reactDom from "react-dom";
import * as reactErrorBoundary from "react-error-boundary";
import * as reactHookForm from "react-hook-form";
import * as reactJsonViewLite from "react-json-view-lite";
import * as reactMarkdown from "react-markdown";
import * as reactResizablePanels from "react-resizable-panels";
import * as reactRouterDom from "react-router-dom";
import * as recharts from "recharts";
import * as rehypeSanitize from "rehype-sanitize";
import * as remarkGfm from "remark-gfm";
import * as sonner from "sonner";
import * as tailwindMerge from "tailwind-merge";
import * as yaml from "yaml";
import * as zod from "zod";
import * as zustand from "zustand";

export const packages = {
  codemirrorLangCpp,
  codemirrorLanguage,
  codemirrorLanguageData,
  codemirrorMerge,
  codemirrorSearch,
  codemirrorState,
  codemirrorView,
  hookformResolvers,
  lezerHighlight,
  radixUiReactAlertDialog,
  radixUiReactCheckbox,
  radixUiReactContextMenu,
  radixUiReactDialog,
  radixUiReactDropdownMenu,
  radixUiReactLabel,
  radixUiReactPopover,
  radixUiReactProgress,
  radixUiReactScrollArea,
  radixUiReactSelect,
  radixUiReactSeparator,
  radixUiReactSlot,
  radixUiReactSwitch,
  radixUiReactTabs,
  radixUiReactToast,
  radixUiReactTooltip,
  tanstackReactQuery,
  tanstackReactTable,
  tanstackReactVirtual,
  tiptapExtensionList,
  tiptapExtensionTable,
  tiptapMarkdown,
  tiptapPm,
  tiptapReact,
  tiptapStarterKit,
  xyflowReact,
  classVarianceAuthority,
  clsx,
  cmdk,
  dagre,
  dateFns,
  elkjs,
  fileSaver,
  lucideReact,
  msw,
  nanoid,
  openapiFetch,
  papaparse,
  prismjs,
  react,
  reactDayPicker,
  reactDom,
  reactErrorBoundary,
  reactHookForm,
  reactJsonViewLite,
  reactMarkdown,
  reactResizablePanels,
  reactRouterDom,
  recharts,
  rehypeSanitize,
  remarkGfm,
  sonner,
  tailwindMerge,
  yaml,
  zod,
  zustand,
};
