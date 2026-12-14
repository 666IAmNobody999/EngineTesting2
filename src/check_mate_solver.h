/*
  Analysis-only consecutive-check mate solver.
  Triggered only in `go infinite` analysis mode under narrow conditions when
  standard alpha-beta search cannot see past a deep forced-check horizon.
*/

#ifndef CHECK_MATE_SOLVER_H_INCLUDED
#define CHECK_MATE_SOLVER_H_INCLUDED

#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "types.h"

namespace Stockfish {

class Position;

class CheckMateSolver {
   public:
    CheckMateSolver() = default;
    ~CheckMateSolver();

    CheckMateSolver(const CheckMateSolver&)            = delete;
    CheckMateSolver& operator=(const CheckMateSolver&) = delete;

    // Fast pre-filter: returns true iff rootPos matches the narrow forced-check
    // puzzle profile (1..6 legal checks, at least one check leaving <= 2 evasions).
    static bool matches_position(const Position& rootPos, const std::vector<Move>& allowedRootMoves);

    // Launch solver asynchronously on a single background thread.
    // No-op if already running. If isRelay is true, solves a sub-position along
    // the main search PV with a compact budget and merges proven moves into cache.
    void start(const std::string&       fen,
               const std::vector<Move>& allowedRootMoves,
               const std::atomic<bool>& searchStop,
               bool                     isRelay = false);

    // Request immediate stop and join the background thread (blocks < 2 ms).
    void stop_and_join();

    // Non-blocking poll from the main search thread.
    // Returns true once when a 100%-verified consecutive-check mate PV is ready.
    bool poll_result(std::vector<Move>& outPv, std::string& outFen, bool& outIsRelay);

    bool has_result() const {
        return resultReady.load(std::memory_order_acquire)
            && !resultConsumed.load(std::memory_order_relaxed);
    }

    bool started() const { return launched.load(std::memory_order_relaxed); }

    bool is_finished() const { return finished.load(std::memory_order_acquire); }

    bool has_cached_proof() const { return hasCache.load(std::memory_order_acquire); }

    // Fast O(1) lookup + independent verification against the cached proof tree
    // from a previously solved position (e.g. after stepping forward along the PV
    // or any defender evasion in the proof tree).
    bool try_cached_proof(const Position&          rootPos,
                          const std::vector<Move>& allowedRootMoves,
                          std::vector<Move>&       outPv,
                          bool&                    outIsAttacker);

    // Clear the cached proof tree (called on Clear Hash / ucinewgame).
    void clear_cache();

   private:
    void run(std::string fen, std::vector<Move> allowedRootMoves, bool isRelay);

    std::thread                   workerThread;
    std::atomic<bool>             launched{false};
    std::atomic<bool>             finished{false};
    std::atomic<bool>             localStop{false};
    std::atomic<bool>             resultReady{false};
    std::atomic<bool>             resultConsumed{false};
    std::atomic<bool>             hasCache{false};
    const std::atomic<bool>*      externalStop = nullptr;
    std::mutex                    resultMutex;
    std::vector<Move>             verifiedPv;
    std::string                   verifiedFen;
    bool                          verifiedIsRelay = false;
    std::unordered_map<Key, Move> cachedProof;
};

}  // namespace Stockfish

#endif  // #ifndef CHECK_MATE_SOLVER_H_INCLUDED
