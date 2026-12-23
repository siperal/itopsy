// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { isWeakVersion } from "../issue";
import { NodeVisualStyle } from "../orb";

interface PackageOptions {
  id: number;
  label: string;
  sublabel: string;
  copyrightText: string;
  downloadLocation: string;
  filesAnalyzed: boolean;
  licenseConcluded: string;
  licenseDeclared: string;
  md5: string;
  name: string;
  purl: string;
  sha1: string;
  sha256: string;
  sourceInfo: string;
  spdxID: string;
  supplier: string;
  version: string;
}

export class PackageNode extends BaseNode {
  readonly kind = "package" as const;

  public readonly sublabel: string;
  public readonly copyrightText: string;
  public readonly downloadLocation: string;
  public readonly filesAnalyzed: boolean;
  public readonly licenseConcluded: string;
  public readonly licenseDeclared: string;
  public readonly md5: string;
  public readonly name: string;
  public readonly purl: string;
  public readonly sha1: string;
  public readonly sha256: string;
  public readonly sourceInfo: string;
  public readonly spdxID: string;
  public readonly supplier: string;
  public readonly version: string;

  constructor(options: PackageOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.copyrightText = options.copyrightText;
    this.downloadLocation = options.downloadLocation;
    this.filesAnalyzed = options.filesAnalyzed;
    this.licenseConcluded = options.licenseConcluded;
    this.licenseDeclared = options.licenseDeclared;
    this.md5 = options.md5;
    this.name = options.name;
    this.purl = options.purl;
    this.sha1 = options.sha1;
    this.sha256 = options.sha256;
    this.sourceInfo = options.sourceInfo;
    this.spdxID = options.spdxID;
    this.supplier = options.supplier;
    this.version = options.version;
  }

  getStyle(): NodeVisualStyle {
    let color = "#7186c4";
    let size = 3;

    // Version check
    if (isWeakVersion(this.version) !== null) {
      color = "#c27c0e";
      size = 4;
    }

    return {
      shape: "circle",
      color,
      size,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedPackageNode = Pick<
  PackageNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "copyrightText"
  | "downloadLocation"
  | "filesAnalyzed"
  | "licenseConcluded"
  | "licenseDeclared"
  | "md5"
  | "name"
  | "purl"
  | "sha1"
  | "sha256"
  | "sourceInfo"
  | "spdxID"
  | "supplier"
  | "version"
>;
