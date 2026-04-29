#include "pin.H"
#include <cstdio>
#include <string>
#include <atomic>
#include <unordered_set>

#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))

// Targets (plain C strings is fine)
static const char* track_functions[] = {
  "DOBFS","TDStep","BUStep","BitmapToQueue","QueueToBitmap",
  "PBFS","Brandes",
  "ShiloachVishkin",
  "Afforest","SampleFrequentElement","Compress","Link",
  "PageRankPull",
  "PageRankPullGS",
  "DeltaStep","RelaxEdges",
  "Hybrid","WorthRelabelling","OrderedCount","RelabelByDegree"
};

static std::unordered_set<std::string> targets;
static PIN_LOCK print_lock;
static std::atomic<bool> g_dump_requested{false};
static std::atomic<bool> g_stop_requested{false};


static VOID DumpStats()
{
    // ... your dump logic ...
    fprintf(stderr, "[PIN] DumpStats(): dumping counters...\n");
}

static VOID GracefulStop()
{
    // ... your stop logic (set your own run-loop exit flag, close SHM, etc.) ...
    fprintf(stderr, "[PIN] GracefulStop(): stopping producer...\n");
    exit(0);
}

// === Optional: a periodic callback to act on flags safely ===
static VOID CheckFlag(VOID *v)
{
    if (g_dump_requested.exchange(false)) {
        DumpStats();
    }
    if (g_stop_requested.load()) {
        GracefulStop();
        // If you want to terminate the whole process after cleanup:
        // PIN_ExitProcess(0);
    }
}

// ---- analysis funcs (very light!) ----
static VOID OnEnter(CHAR* name) {
  PIN_GetLock(&print_lock, 0);
  fprintf(stdout, "[enter] %s\n", name);
  fflush(stdout);
  PIN_ReleaseLock(&print_lock);
}

static VOID OnExit(CHAR* name) {
  PIN_GetLock(&print_lock, 0);
  fprintf(stdout, "[exit ] %s\n", name);
  fflush(stdout);
  PIN_ReleaseLock(&print_lock);
}

// Match helper: exact or substring (handles namespaces/mangling heuristically)
static BOOL MatchesTarget(const std::string& rtnName) {
  if (targets.count(rtnName)) return TRUE;
  for (const auto& t : targets) {
    if (rtnName.find(t) != std::string::npos) return TRUE;
  }
  return FALSE;
}

static VOID InstrumentRoutine(RTN rtn) {
  if (!RTN_Valid(rtn)) return;

  const std::string name = PIN_UndecorateSymbolName(RTN_Name(rtn), UNDECORATION_NAME_ONLY);
  if (!MatchesTarget(name)) return;

  RTN_Open(rtn);
  // routine entry
  RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)OnEnter,
                 IARG_PTR, name.c_str(), IARG_END);
  // routine exit (runs at every return)
  RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)OnExit,
                 IARG_PTR, name.c_str(), IARG_END);
  
  RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CheckFlag, IARG_END);

  RTN_Close(rtn);

  PIN_GetLock(&print_lock, 0);
  fprintf(stdout, "Instrumented: %s\n", name.c_str());
  fflush(stdout);
  PIN_ReleaseLock(&print_lock);
}

VOID ImageLoad(IMG img, VOID* /*v*/) {
  // If functions may be in shared libs, do NOT filter to main exe.
  // if (!IMG_IsMainExecutable(img)) return;

  // 1) Scan all routines in this image and match by (sub)string name.
  for (SEC sec = IMG_SecHead(img); SEC_Valid(sec); sec = SEC_Next(sec)) {
    for (RTN rtn = SEC_RtnHead(sec); RTN_Valid(rtn); rtn = RTN_Next(rtn)) {
      InstrumentRoutine(rtn);
    }
  }

  // 2) Optional: also try direct exact-find for unmangled names.
  for (size_t i = 0; i < ARRAY_SIZE(track_functions); ++i) {
    RTN r = RTN_FindByName(img, track_functions[i]);
    if (RTN_Valid(r)) InstrumentRoutine(r);
  }
}

// Return TRUE to deliver the signal to the application as usual.
// Return FALSE to suppress delivery to the app (the tool has "handled" it).
static BOOL SignalHandler(THREADID tid,
  INT32 sig,
  CONTEXT *ctxt,
  BOOL hasAppHandler,
  const EXCEPTION_INFO *pExceptInfo,
  VOID *v)
{
  switch (sig) 
  {
    case SIGUSR1:
    g_dump_requested.store(true, std::memory_order_relaxed);
    // Usually still deliver to app unless you intentionally hide it:
    return TRUE;

    case SIGTERM:
    case SIGINT:
    g_stop_requested.store(true, std::memory_order_relaxed);
    // Often, you DO want the app to see SIGTERM too; choose as needed:
    return TRUE;

    default:
    // Don’t interfere with other signals:
    return TRUE;
  }
}

int main(int argc, char* argv[]) {
    PIN_InitSymbolsAlt(EXPORT_SYMBOLS);
  if (PIN_Init(argc, argv)) return 1;

  PIN_InterceptSignal(SIGUSR1, SignalHandler, nullptr);
  PIN_InterceptSignal(SIGTERM, SignalHandler, nullptr);
  PIN_InterceptSignal(SIGINT,  SignalHandler, nullptr);
  
  PIN_InitLock(&print_lock);
  for (size_t i = 0; i < ARRAY_SIZE(track_functions); ++i)
    targets.insert(track_functions[i]);

  IMG_AddInstrumentFunction(ImageLoad, nullptr);

  PIN_StartProgram(); // never returns
  return 0;
}
