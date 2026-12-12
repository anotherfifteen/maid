# VX-API rule bench

A labeled Windows test set for maid's rule layer (anti.py, apihash.py, capabilities.py), built from
smelly_vx's [VX-API](https://github.com/vxunderground/VX-API) (MIT licence): about 250 small functions,
each named for the single technique it implements. Names are the ground truth; the rules never see
them (they read instructions, imports and strings).

The source is not vendored here. To rebuild the objects (needs MinGW-w64; nothing is run):

    git clone --depth 1 https://github.com/vxunderground/vx-api
    python bench/vxapi/build.py vx-api/VX-API build/   # compiles each .cpp to a COFF object
    python bench/vxapi/run.py build/ --out results.json

`labels.json` lists the functions whose technique a rule should name, by category, and the
functions that only look like it (a PEB read for the OS version is not a debugger check). `run.py`
reports, per category, the functions flagged, the true and false ones, and the "debugger check"
precision that the PEB and information-class fixes were made for.
