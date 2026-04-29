/*
 * Copyright (C) 2007-2023 Intel Corporation.
 * SPDX-License-Identifier: MIT
 */

/*! @file
 *  This is an example of the PIN tool that demonstrates some basic PIN APIs 
 *  and could serve as the starting point for developing your first PIN tool
 */

 #include "pagemap.hh"
 #include "cmath"
 
 #include "pin.H"
 #include <iostream>
 #include <unordered_map>
 #include <map>
 #include <set>
 #include <string>
 #include <fstream>

 #include <sys/mman.h>
 using std::cerr;
 using std::endl;
 using std::string;
 
 #define TRACE_BUF_CAP 1024
 typedef struct  {
     size_t head; // writer index
     size_t tail; // reader index
     uint64_t  memref[TRACE_BUF_CAP];
     int pid;
 } shared_buffer;
 
 shared_buffer* buffer;
 int incr = 0;

pagemap* page_map_ptr = nullptr;
std::map<UINT64, uint8_t> pte_block_occupancy;

TLS_KEY g_tls_key;
PIN_LOCK    g_merge_lock;

struct ThreadData 
{
    std::map<UINT64, uint8_t> pte_block_occupancy;
    std::map<UINT64, uint8_t> vpCacheBlockSeen;
};
 
 /* ================================================================== */
 // Global variables
 /* ================================================================== */
 
 UINT64 insCount    = 0; //number of dynamically executed instructions
 UINT64 bblCount    = 0; //number of dynamically executed basic blocks
 UINT64 threadCount = 0; //total number of threads, including main thread
 
 std::ofstream outfile;
 std::ofstream pteOutfile;
 
 
 /* ===================================================================== */
 // Command line switches
 /* ===================================================================== */
 
 KNOB<std::string>KnobTraceFileName(KNOB_MODE_WRITEONCE,  "pintool", "o", "temp_memory_mapped.xz", "Name of trace file");
 
 /* ===================================================================== */
 // Utilities
 /* ===================================================================== */
 
 /*!
  *  Print out help message.
  */
 INT32 Usage()
 {
     cerr << "This tool prints out the number of dynamically executed " << endl
          << "instructions, basic blocks and threads in the application." << endl
          << endl;
 
     cerr << KNOB_BASE::StringKnobSummary() << endl;
 
     return -1;
 }
 
 /* ===================================================================== */
 // Analysis routines
 /* ===================================================================== */
 
 /*!
  * Increase counter of the executed basic blocks and instructions.
  * This function is called for every basic block when it is about to be executed.
  * @param[in]   numInstInBbl    number of instructions in the basic block
  * @note use atomic operations for multi-threaded applications
  */
 VOID CountBbl(UINT32 numInstInBbl)
 {
     bblCount++;
     insCount += numInstInBbl;
 }
 
 size_t GetPageSize() { return static_cast< size_t >(getpagesize()); }

 // Convert integer to hex string
std::string intToHex(uint64_t value) {
    std::ostringstream oss;
    oss << std::hex << std::uppercase << value;
    return oss.str();
}

// Constants for 4KB pages and 8-page regions (32KB)
static constexpr uint64_t PAGE_SHIFT   = 12;      // 4KB
static constexpr uint64_t REGION_BITS  = 3;       // 8 pages per region
static constexpr uint64_t REGION_SHIFT = PAGE_SHIFT + REGION_BITS;
static constexpr uint64_t REGION_MASK  = (1u << REGION_BITS) - 1;

VOID WriteToBuffer(UINT64 memOp, THREADID tid)
{
    auto* td = static_cast<ThreadData*>(PIN_GetThreadData(g_tls_key, tid));
    if (!td) return;

    // Translate VA -> PA
    uint64_t pa = page_map_ptr->lookup(memOp);
    if (pa == 0) return; // unmapped; if PA=0 could be valid on your system, adjust this check

    // VA page and 32KB region information
    const uint64_t vp_page   = memOp >> PAGE_SHIFT;       // virtual page number
    const uint64_t vp_region = memOp >> REGION_SHIFT;     // 32KB region number
    const unsigned idx       = static_cast<unsigned>(vp_page & REGION_MASK); // 0..7 within region

    // Occupancy bitmap per 32KB region (use uint8_t/uint16_t/uint32_t as you prefer)
    auto& occ = td->pte_block_occupancy[vp_region]; // creates 0-initialized entry if missing
    occ |= (1u << idx); // mark this page within the 8-page region as present

    // // Store VP->PP page mapping (use integers, not strings)
    // const uint64_t pp_page = pa >> PAGE_SHIFT;
}

 
 /* ===================================================================== */
 // Instrumentation callbacks
 /* ===================================================================== */
 
 /*!
  * Insert call to the CountBbl() analysis routine before every basic block 
  * of the trace.
  * This function is called every time a new trace is encountered.
  * @param[in]   trace    trace to be instrumented
  * @param[in]   v        value specified by the tool in the TRACE_AddInstrumentFunction
  *                       function call
  */
 VOID Instruction(INS ins, VOID* v)
 {
      // instrument memory reads and writes
   UINT32 memOperands = INS_MemoryOperandCount(ins);
 
   // Iterate over each memory operand of the instruction.
   for (UINT32 memOp = 0; memOp < memOperands; memOp++) 
   {
     if (INS_MemoryOperandIsRead(ins, memOp))
       INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)WriteToBuffer, IARG_MEMORYOP_EA, memOp, IARG_THREAD_ID, IARG_END);
     if (INS_MemoryOperandIsWritten(ins, memOp))
       INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)WriteToBuffer, IARG_MEMORYOP_EA, memOp, IARG_THREAD_ID, IARG_END);
   }
 
 }
 
 /*!
  * Increase counter of threads in the application.
  * This function is called for every thread created by the application when it is
  * about to start running (including the root thread).
  * @param[in]   threadIndex     ID assigned by PIN to the new thread
  * @param[in]   ctxt            initial register state for the new thread
  * @param[in]   flags           thread creation flags (OS specific)
  * @param[in]   v               value specified by the tool in the 
  *                              PIN_AddThreadStartFunction function call
  */
 VOID ThreadStart(THREADID threadIndex, CONTEXT* ctxt, INT32 flags, VOID* v) { 
    threadCount++; 
    auto* td = new ThreadData();
    PIN_SetThreadData(g_tls_key, td, threadIndex);
}
 
 /*!
  * Print out analysis results.
  * This function is called when the application exits.
  * @param[in]   code            exit code of the application
  * @param[in]   v               value specified by the tool in the 
  *                              PIN_AddFiniFunction function call
  */
 VOID Fini(INT32 code, VOID* v)
 {
   for(auto entry: pte_block_occupancy)
   {
    outfile << std::hex << entry.first << ", " << __builtin_popcount(entry.second) << '\n';
   }
   outfile.close();
   std::cout << "Number of threads: " << threadCount << std::endl;
 }

 VOID ThreadFini(THREADID tid, const CONTEXT*, INT32, VOID*)
{
    auto* td = static_cast<ThreadData*>(PIN_GetThreadData(g_tls_key, tid));
    if (!td) return;

    // Merge into the global map with a lock
    PIN_GetLock(&g_merge_lock, tid+1);
    for (const auto& kv : td->pte_block_occupancy) {
        pte_block_occupancy[kv.first] |= kv.second;
    }
    PIN_ReleaseLock(&g_merge_lock);

    delete td;
}
 
 /*!
  * The main procedure of the tool.
  * This function is called when the application image is loaded but not yet started.
  * @param[in]   argc            total number of elements in the argv array
  * @param[in]   argv            array of command line arguments, 
  *                              including pin -t <toolname> -- ...
  */
 int main(int argc, char* argv[])
 {
     // Initialize PIN library. Print help message if -h(elp) is specified
     // in the command line or the command line is invalid
     if (PIN_Init(argc, argv))
     {
         return Usage();
     }

     PIN_InitLock(&g_merge_lock);
    g_tls_key = PIN_CreateThreadDataKey(nullptr);

 
     string fileName = KnobTraceFileName.Value();
     std::cout << fileName << '\n';
    //;  string pteMappingFileName = KnobTraceFileName.Value() + ".pte_mapping";
     
    outfile.open(fileName.c_str(), std::ios_base::binary | std::ios_base::trunc);
    if (!outfile) {
        std::cout << "Couldn't open output trace file. Exiting." << std::endl;
        exit(1);
    }

    // pteOutfile.open(pteMappingFileName.c_str(), std::ios_base::binary | std::ios_base::trunc);
    // if (!pteOutfile) {
    //     std::cout << "Couldn't open output trace file. Exiting." << std::endl;
    //     exit(1);
    // }

    //  if (!fileName.empty())
    //  {
    //     int fd = open(fileName.c_str(), O_RDWR | O_CREAT, 0666);
    //     ftruncate(fd, sizeof(shared_buffer));
    //     buffer = (shared_buffer*) mmap(NULL, sizeof(shared_buffer),
    //                                     PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    // }
 
     page_map_ptr = new pagemap(PIN_GetPid());
 
     // Register function to be called to instrument traces
     INS_AddInstrumentFunction(Instruction, 0);

     PIN_AddThreadStartFunction(ThreadStart, 0);
     PIN_AddThreadFiniFunction(ThreadFini, 0);
 
     // Register function to be called when the application exits
     PIN_AddFiniFunction(Fini, 0);
     // Start the program, never returns
     PIN_StartProgram();
 
     return 0;
 }
 
 /* ===================================================================== */
 /* eof */
 /* ===================================================================== */
 