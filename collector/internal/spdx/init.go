// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// spdx2memgraph imports a Syft-generated SPDX 2.3 JSON document into Memgraph.
//
// Graph model
//
//	Nodes:
//	  (:SPDXElement:SPDXDocument {spdxID, name, spdxVersion, dataLicense,
//	                              documentNamespace, licenseListVersion,
//	                              creators, created})
//	  (:SPDXElement:Package      {spdxID, name, version, supplier,
//	                              downloadLocation, filesAnalyzed,
//	                              sourceInfo, licenseConcluded,
//	                              licenseDeclared, copyrightText,
//	                              sha1, sha256, md5, purl})
//	  (:SPDXElement:File         {spdxID, fileName, fileTypes,
//	                              licenseConcluded, licenseInfoInFiles,
//	                              copyrightText, sha1, sha256, md5})
//
//	Edges:
//	  (a:SPDXElement)-[:<SPDX relationshipType>]->(b:SPDXElement)
//	  e.g. DEPENDENCY_OF, DESCRIBES, CONTAINS, ...
//

package spdx

const SPDX_INPUT = "spdx.json"

const BATCH_SIZE = 500
