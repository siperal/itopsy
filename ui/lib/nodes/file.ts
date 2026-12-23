// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface FileOptions {
  id: number;
  label: string;
  sublabel: string;
  copyrightText: string;
  fileName: string;
  fileTypes: string[];
  licenseConcluded: string;
  licenseInfoInFiles: string[];
  md5: string;
  sha1: string;
  sha256: string;
  spdxID: string;
}

export class FileNode extends BaseNode {
  readonly kind = "file" as const;

  public readonly sublabel: string;
  public readonly copyrightText: string;
  public readonly fileName: string;
  public readonly fileTypes: string[];
  public readonly licenseConcluded: string;
  public readonly licenseInfoInFiles: string[];
  public readonly md5: string;
  public readonly sha1: string;
  public readonly sha256: string;
  public readonly spdxID: string;

  constructor(options: FileOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.copyrightText = options.copyrightText;
    this.fileName = options.fileName;
    this.fileTypes = options.fileTypes;
    this.licenseConcluded = options.licenseConcluded;
    this.licenseInfoInFiles = options.licenseInfoInFiles;
    this.md5 = options.md5;
    this.sha1 = options.sha1;
    this.sha256 = options.sha256;
    this.spdxID = options.spdxID;
  }

  getStyle(): NodeVisualStyle {
    // Numerous and rarely of interest: small and neutral.
    return {
      shape: "square",
      color: "#7f8ea3",
      size: 4,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedFileNode = Pick<
  FileNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "copyrightText"
  | "fileName"
  | "fileTypes"
  | "licenseConcluded"
  | "licenseInfoInFiles"
  | "md5"
  | "sha1"
  | "sha256"
  | "spdxID"
>;
