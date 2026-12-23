// Indexes
SHOW INDEXES;
DROP INDEX ON :BomObject(bomRef);

// Show all data
MATCH (n)-[r]->(m)
RETURN n, r, m
LIMIT 100;

// List all labels
MATCH (n)
WITH DISTINCT labels(n) AS labelList
UNWIND labelList AS label
RETURN DISTINCT label
ORDER BY label;

// List edge types
MATCH ()-[r]->() 
RETURN distinct type(r) AS edgeType;

// Delete all records
MATCH (n)
DETACH DELETE n;

// List assets
MATCH (n:Asset)
RETURN n
LIMIT 10;

// List SBOMs that belongs to an asset
MATCH (a:Asset {id: 'tp@siperal'})-[r1]->(b:RootComponent)-[r2]->(c:Component)
RETURN a,r1,b,r2,c


// -------------------------



# Which application contains which components:
MATCH (a:Application)-[:CONTAINS]->(c:Component)
RETURN a.name AS app, c.name AS component, c.version
ORDER BY component;

# Everything an application transitively pulls in:
MATCH (a:Application)-[:CONTAINS]->(:Component)-[:DEPENDS_ON*1..]->(d:Component)
RETURN DISTINCT a.name AS app, d.name AS dependency, d.version
ORDER BY dependency;

Direct dependencies of one specific library (e.g. aes-gcm):
MATCH (c:Component {name: 'aes-gcm'})-[:DEPENDS_ON]->(d)
RETURN c.name, c.version, d.name, d.version;

Reverse: who depends on a library (impact analysis):
MATCH (x:Component)-[:DEPENDS_ON]->(target:Component {name: 'rustls'})
RETURN x.name AS dependent, x.version;

Licenses in use across the whole app:
MATCH (a:Application)-[:CONTAINS]->(c:Component)
UNWIND c.licenses AS lic
RETURN lic, count(*) AS packages
ORDER BY packages DESC;

Full shortest path between the app and a nested dep:
MATCH (a:Application {isRoot:true}), (d:Component {name: 'ghash'})
MATCH p = shortestPath((a)-[:CONTAINS|DEPENDS_ON*..10]->(d))
RETURN p;