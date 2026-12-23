// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface SPDXDocumentOptions {
  id: number;
  label: string;
  sublabel: string;
  created: string;
  creators: string[];
  dataLicense: string;
  documentNamespace: string;
  licenseListVersion: string;
  name: string;
  spdxID: string;
  spdxVersion: string;
}

export class SPDXDocumentNode extends BaseNode {
  readonly kind = "spdxdocument" as const;

  public readonly sublabel: string;
  public readonly created: string;
  public readonly creators: string[];
  public readonly dataLicense: string;
  public readonly documentNamespace: string;
  public readonly licenseListVersion: string;
  public readonly name: string;
  public readonly spdxID: string;
  public readonly spdxVersion: string;

  constructor(options: SPDXDocumentOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.created = options.created;
    this.creators = options.creators;
    this.dataLicense = options.dataLicense;
    this.documentNamespace = options.documentNamespace;
    this.licenseListVersion = options.licenseListVersion;
    this.name = options.name;
    this.spdxID = options.spdxID;
    this.spdxVersion = options.spdxVersion;
  }

  getStyle(): NodeVisualStyle {
    // Root of the compliance graph, like the application in an SBOM.
    return {
      shape: "hexagon",
      color: "#5b3fa8",
      size: 12,
      label: this.label,
      fontSize: 5,
    };
  }
}

export type SerializedSPDXDocumentNode = Pick<
  SPDXDocumentNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "created"
  | "creators"
  | "dataLicense"
  | "documentNamespace"
  | "licenseListVersion"
  | "name"
  | "spdxID"
  | "spdxVersion"
>;
