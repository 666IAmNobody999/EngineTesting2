// HuanShen Selective LLVM IR Obfuscator Pass Plugin (v14)
// Applied EXCLUSIVELY to license_integrity.cpp via -fpass-plugin=...
// Never touches search.cpp, evaluate.cpp, or NNUE hot loops (0% NPS/strength impact).
//
// Passes applied to cold HuanShen::LicenseGuard functions:
//   1. Control-Flow Flattening (CFF) with randomized 32-bit state IDs and volatile opaque-zero masking
//   2. Mixed Boolean-Arithmetic (MBA) integer instruction substitution
//   3. Opaque Predicates & Bogus Control Flow (BCF) backed by volatile internal globals
//
// Compatible with LLVM 18 - 24+ (Windows MSYS2 clang64 DLL & Linux ELF .so).

#include "llvm/Config/llvm-config.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"
#if LLVM_VERSION_MAJOR >= 22
#include "llvm/Plugins/PassPlugin.h"
#else
#include "llvm/Passes/PassPlugin.h"
#endif
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/Local.h"

#include <cstdint>
#include <cstdlib>
#include <vector>

using namespace llvm;

namespace {

struct SplitMix64 {
    uint64_t state;
    explicit SplitMix64(uint64_t seed) : state(seed ? seed : 0x9E3779B97F4A7C15ULL) {}
    uint64_t next() {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z          = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z          = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint32_t next32() { return static_cast<uint32_t>(next() >> 16); }
};

static uint64_t getSeed() {
    if (const char* env = std::getenv("HS_VM_SEED"))
    {
        char*    end = nullptr;
        uint64_t v   = std::strtoull(env, &end, 16);
        if (v != 0)
            return v;
    }
    return 0xA3C59AC3B1E47D29ULL;
}

static bool shouldObfuscateFunction(const Function& F) {
    if (F.isDeclaration() || F.empty())
        return false;
    if (F.hasOptNone())
        return false;
    StringRef name = F.getName();
    // Only transform HuanShen / LicenseGuard functions (leave STL/CRT/intrinsics untouched)
    return name.contains("LicenseGuard") || name.contains("HuanShen") || name.contains("hs_obf_test");
}

static bool hasUnsupportedCFGFeatures(const Function& F) {
    for (const BasicBlock& BB : F)
    {
        if (BB.isEHPad() || BB.isLandingPad())
            return true;
        for (const Instruction& I : BB)
        {
            if (isa<InvokeInst>(I) || isa<IndirectBrInst>(I) || isa<CallBrInst>(I)
                || isa<CatchSwitchInst>(I) || isa<CatchPadInst>(I) || isa<CleanupPadInst>(I)
                || isa<ResumeInst>(I))
                return true;
            if (const auto* CI = dyn_cast<CallInst>(&I))
            {
                if (CI->isMustTailCall() || CI->isInlineAsm())
                    return true;
            }
        }
    }
    return false;
}

// Compute a runtime opaque zero: ((x * (x + 1)) & 1) == 0 for every integer x.
// Because x is loaded from a volatile internal global, LLVM LTO cannot fold it.
static Value* buildOpaqueZero(IRBuilder<>& B, GlobalVariable* opaqueGV, Type* targetTy) {
    Type*  i32Ty  = Type::getInt32Ty(B.getContext());
    Value* x      = B.CreateLoad(i32Ty, opaqueGV, /*isVolatile=*/true, "hs.ox");
    Value* xp1    = B.CreateAdd(x, ConstantInt::get(i32Ty, 1));
    Value* prod   = B.CreateMul(x, xp1);
    Value* z32    = B.CreateAnd(prod, ConstantInt::get(i32Ty, 1));
    if (targetTy == i32Ty)
        return z32;
    return B.CreateZExtOrTrunc(z32, targetTy);
}

static inline bool isBranchOpcode(unsigned opc) {
#if LLVM_VERSION_MAJOR >= 23
    return opc == Instruction::UncondBr || opc == Instruction::CondBr;
#else
    return opc == Instruction::Br;
#endif
}

static inline Value* getCondBranchCondition(Instruction* T) {
#if LLVM_VERSION_MAJOR >= 23
    return cast<CondBrInst>(T)->getCondition();
#else
    return cast<BranchInst>(T)->getCondition();
#endif
}

// Pass 1: Control-Flow Flattening (CFF)
static void flattenFunction(Function& F, GlobalVariable* opaqueGV, SplitMix64& rng) {
    if (F.size() < 4 || hasUnsupportedCFGFeatures(F))
        return;

    // Collect original basic blocks (excluding entry block)
    std::vector<BasicBlock*> origBBs;
    origBBs.reserve(F.size());
    for (BasicBlock& BB : F)
        origBBs.push_back(&BB);

    BasicBlock* entryBB = origBBs[0];
    origBBs.erase(origBBs.begin());

    // Only flatten when entry ends in an unconditional/conditional branch
    Instruction* entryTerm = entryBB->getTerminator();
    if (!entryTerm || !isBranchOpcode(entryTerm->getOpcode()))
        return;

    // Ensure every block in origBBs ends in Br, Ret, or Unreachable
    for (BasicBlock* BB : origBBs)
    {
        Instruction* T = BB->getTerminator();
        if (!T)
            return;
        unsigned opc = T->getOpcode();
        if (!isBranchOpcode(opc) && opc != Instruction::Ret && opc != Instruction::Unreachable)
            return;
    }

    // Step 1: Demote all PHI nodes and cross-block SSA values to stack slots
    // using LLVM's own DemotePHIToStack / DemoteRegToStack (100% SSA-safe).
    std::vector<PHINode*> phis;
    for (BasicBlock& BB : F)
        for (Instruction& I : BB)
            if (auto* PN = dyn_cast<PHINode>(&I))
                phis.push_back(PN);
    for (PHINode* PN : phis)
        DemotePHIToStack(PN);

    std::vector<Instruction*> regsToDemote;
    for (BasicBlock& BB : F)
    {
        for (Instruction& I : BB)
        {
            if (isa<AllocaInst>(I) && &BB == entryBB)
                continue;
            if (I.getType()->isVoidTy() || I.getType()->isTokenTy() || I.isTerminator())
                continue;
            bool usedOutside = false;
            for (const Use& U : I.uses())
            {
                if (const auto* UI = dyn_cast<Instruction>(U.getUser()))
                {
                    if (UI->getParent() != &BB)
                    {
                        usedOutside = true;
                        break;
                    }
                }
            }
            if (usedOutside)
                regsToDemote.push_back(&I);
        }
    }
    for (Instruction* I : regsToDemote)
        DemoteRegToStack(*I);

    // If entry block ends in conditional branch, split its terminator into a new block
    if (entryTerm->getNumSuccessors() == 2)
    {
        BasicBlock* splitBB = entryBB->splitBasicBlock(entryTerm, "hs.entry.split");
        origBBs.insert(origBBs.begin(), splitBB);
        entryTerm = entryBB->getTerminator();
    }

    // Assign unique randomized 32-bit state IDs to each flattened block
    LLVMContext& C     = F.getContext();
    IntegerType* i32Ty = Type::getInt32Ty(C);
    std::vector<uint32_t> stateIds;
    stateIds.reserve(origBBs.size());
    for (size_t i = 0; i < origBBs.size(); ++i)
    {
        uint32_t id = 0;
        bool     dup;
        do
        {
            id  = rng.next32() | 1u;
            dup = false;
            for (uint32_t existing : stateIds)
            {
                if (existing == id)
                {
                    dup = true;
                    break;
                }
            }
        } while (dup);
        stateIds.push_back(id);
    }

    auto findStateId = [&](BasicBlock* target) -> uint32_t {
        for (size_t i = 0; i < origBBs.size(); ++i)
            if (origBBs[i] == target)
                return stateIds[i];
        return 0;
    };

    BasicBlock* firstTarget = entryTerm->getSuccessor(0);
    uint32_t    firstState  = findStateId(firstTarget);
    if (firstState == 0)
        return;

    // Create dispatcher blocks
    BasicBlock* loopEntry   = BasicBlock::Create(C, "hs.cff.loop", &F);
    BasicBlock* loopEnd     = BasicBlock::Create(C, "hs.cff.end", &F);
    BasicBlock* defaultBB   = BasicBlock::Create(C, "hs.cff.def", &F);

    // Allocate state variable in entry block
    IRBuilder<> entryB(&*entryBB->getFirstInsertionPt());
    AllocaInst* switchVar = entryB.CreateAlloca(i32Ty, nullptr, "hs.state");

    // Rewrite entry terminator to initialize state and jump to loopEntry
    entryTerm->eraseFromParent();
    IRBuilder<> entryEndB(entryBB);
    Value*      ozEntry = buildOpaqueZero(entryEndB, opaqueGV, i32Ty);
    entryEndB.CreateStore(
      entryEndB.CreateXor(ConstantInt::get(i32Ty, firstState), ozEntry), switchVar);
    entryEndB.CreateBr(loopEntry);

    // Build loopEntry: load state ^ opaqueZero -> switch
    IRBuilder<> loopB(loopEntry);
    Value*      curState = loopB.CreateLoad(i32Ty, switchVar, "hs.cur");
    Value*      ozLoop   = buildOpaqueZero(loopB, opaqueGV, i32Ty);
    Value*      dispVal  = loopB.CreateXor(curState, ozLoop);
    SwitchInst* sw       = loopB.CreateSwitch(dispVal, defaultBB, origBBs.size());

    // defaultBB -> loopEnd -> loopEntry
    IRBuilder<>(defaultBB).CreateBr(loopEnd);
    IRBuilder<>(loopEnd).CreateBr(loopEntry);

    // Add cases & rewrite each block's Br terminator to update switchVar -> loopEnd
    for (size_t i = 0; i < origBBs.size(); ++i)
    {
        BasicBlock* BB = origBBs[i];
        sw->addCase(ConstantInt::get(i32Ty, stateIds[i]), BB);

        Instruction* T = BB->getTerminator();
        if (!T || !isBranchOpcode(T->getOpcode()))
            continue;

        if (T->getNumSuccessors() == 1)
        {
            uint32_t nextId = findStateId(T->getSuccessor(0));
            if (nextId == 0)
                continue;
            IRBuilder<> B(T);
            Value*      oz = buildOpaqueZero(B, opaqueGV, i32Ty);
            B.CreateStore(B.CreateXor(ConstantInt::get(i32Ty, nextId), oz), switchVar);
            B.CreateBr(loopEnd);
            T->eraseFromParent();
        }
        else if (T->getNumSuccessors() == 2)
        {
            uint32_t tId = findStateId(T->getSuccessor(0));
            uint32_t fId = findStateId(T->getSuccessor(1));
            if (tId == 0 || fId == 0)
                continue;
            Value*      cond = getCondBranchCondition(T);
            IRBuilder<> B(T);
            Value*      oz   = buildOpaqueZero(B, opaqueGV, i32Ty);
            Value*      sel  = B.CreateSelect(cond, ConstantInt::get(i32Ty, tId),
                                              ConstantInt::get(i32Ty, fId));
            B.CreateStore(B.CreateXor(sel, oz), switchVar);
            B.CreateBr(loopEnd);
            T->eraseFromParent();
        }
    }
}

// Pass 2: MBA (Mixed Boolean-Arithmetic) Instruction Substitution
static void substituteMBA(Function& F, GlobalVariable* opaqueGV, SplitMix64& rng) {
    std::vector<BinaryOperator*> candidates;
    for (BasicBlock& BB : F)
    {
        for (Instruction& I : BB)
        {
            auto* BO = dyn_cast<BinaryOperator>(&I);
            if (!BO)
                continue;
            Type* ty = BO->getType();
            if (!ty->isIntegerTy(32) && !ty->isIntegerTy(64))
                continue;
            unsigned opc = BO->getOpcode();
            if (opc == Instruction::Add || opc == Instruction::Sub || opc == Instruction::Xor
                || opc == Instruction::And || opc == Instruction::Or)
            {
                if ((rng.next() % 100) < 60)
                    candidates.push_back(BO);
            }
        }
    }

    for (BinaryOperator* BO : candidates)
    {
        IRBuilder<> B(BO);
        Value*      a   = BO->getOperand(0);
        Value*      b   = BO->getOperand(1);
        Type*       ty  = BO->getType();
        Value*      res = nullptr;

        switch (BO->getOpcode())
        {
        case Instruction::Add: {
            // (a ^ b) + 2 * (a & b)
            Value* x  = B.CreateXor(a, b);
            Value* an = B.CreateAnd(a, b);
            Value* sh = B.CreateShl(an, ConstantInt::get(ty, 1));
            res       = B.CreateAdd(x, sh);
            break;
        }
        case Instruction::Sub: {
            // (a ^ ~b) + 2 * (a & ~b) + 1
            Value* nb = B.CreateNot(b);
            Value* x  = B.CreateXor(a, nb);
            Value* an = B.CreateAnd(a, nb);
            Value* sh = B.CreateShl(an, ConstantInt::get(ty, 1));
            res       = B.CreateAdd(B.CreateAdd(x, sh), ConstantInt::get(ty, 1));
            break;
        }
        case Instruction::Xor: {
            // (a | b) - (a & b)
            res = B.CreateSub(B.CreateOr(a, b), B.CreateAnd(a, b));
            break;
        }
        case Instruction::And: {
            // ~(~a | ~b)
            res = B.CreateNot(B.CreateOr(B.CreateNot(a), B.CreateNot(b)));
            break;
        }
        case Instruction::Or: {
            // (a ^ b) + (a & b)
            res = B.CreateAdd(B.CreateXor(a, b), B.CreateAnd(a, b));
            break;
        }
        default:
            break;
        }

        if (res)
        {
            // Periodically mix volatile opaque zero so LTO cannot collapse MBA back
            if ((rng.next() & 3u) == 0u)
                res = B.CreateXor(res, buildOpaqueZero(B, opaqueGV, ty));
            BO->replaceAllUsesWith(res);
            BO->eraseFromParent();
        }
    }
}

// Pass 3: Opaque Predicates & Bogus Control Flow (BCF)
static void insertBogusCF(Function& F, GlobalVariable* opaqueGV, SplitMix64& rng) {
    if (hasUnsupportedCFGFeatures(F))
        return;

    std::vector<BasicBlock*> targets;
    for (BasicBlock& BB : F)
    {
        if (&BB == &F.getEntryBlock())
            continue;
        if (BB.isEHPad() || isa<PHINode>(BB.front()))
            continue;
        if (BB.size() < 3)
            continue;
        if ((rng.next() % 100) < 35)
            targets.push_back(&BB);
    }

    LLVMContext& C     = F.getContext();
    IntegerType* i32Ty = Type::getInt32Ty(C);

    for (BasicBlock* BB : targets)
    {
        Instruction* splitPt = &*BB->getFirstInsertionPt();
        if (!splitPt || splitPt->isTerminator())
            continue;

        BasicBlock* contBB = BB->splitBasicBlock(splitPt, "hs.bcf.cont");
        BasicBlock* junkBB = BasicBlock::Create(C, "hs.bcf.junk", &F, contBB);

        // Replace unconditional branch at end of BB with always-true opaque predicate
        Instruction* oldBr = BB->getTerminator();
        IRBuilder<>  B(oldBr);
        Value*       oz   = buildOpaqueZero(B, opaqueGV, i32Ty);
        Value*       cond = B.CreateICmpEQ(oz, ConstantInt::get(i32Ty, 0));
        B.CreateCondBr(cond, contBB, junkBB);
        oldBr->eraseFromParent();

        // Populate junkBB with scrambled volatile ops + jump to contBB
        IRBuilder<> JB(junkBB);
        Value*      jv = JB.CreateLoad(i32Ty, opaqueGV, /*isVolatile=*/true);
        jv             = JB.CreateXor(JB.CreateMul(jv, ConstantInt::get(i32Ty, rng.next32() | 1u)),
                                      ConstantInt::get(i32Ty, rng.next32()));
        JB.CreateStore(jv, opaqueGV, /*isVolatile=*/true);
        JB.CreateBr(contBB);
    }
}

struct HuanShenObfPass : public PassInfoMixin<HuanShenObfPass> {
    PreservedAnalyses run(Module& M, ModuleAnalysisManager&) {
        // Prevent double execution during LTO phases
        if (M.getNamedMetadata("hs.obf.applied"))
            return PreservedAnalyses::all();

        std::vector<Function*> funcs;
        for (Function& F : M)
            if (shouldObfuscateFunction(F))
                funcs.push_back(&F);

        if (funcs.empty())
            return PreservedAnalyses::all();

        M.getOrInsertNamedMetadata("hs.obf.applied");

        SplitMix64 rng(getSeed());

        // Create module-internal volatile opaque seed global
        IntegerType*    i32Ty = Type::getInt32Ty(M.getContext());
        GlobalVariable* opaqueGV =
          new GlobalVariable(M, i32Ty, /*isConstant=*/false, GlobalValue::InternalLinkage,
                             ConstantInt::get(i32Ty, rng.next32() | 1u), "hs_obf_opaque_seed");

        unsigned obfCount = 0;
        for (Function* F : funcs)
        {
            flattenFunction(*F, opaqueGV, rng);
            substituteMBA(*F, opaqueGV, rng);
            insertBogusCF(*F, opaqueGV, rng);
            F->addFnAttr(Attribute::NoInline);

            if (verifyFunction(*F, &errs()))
            {
                errs() << "[hs_obf_pass] IR verification failed on function: " << F->getName()
                       << "\n";
                std::abort();
            }
            ++obfCount;
        }

        if (obfCount > 0)
            errs() << "[hs_obf_pass] Obfuscated " << obfCount
                   << " cold authorization functions in " << M.getName() << "\n";

        return PreservedAnalyses::none();
    }
};

}  // namespace

#if defined(_WIN32)
extern "C" __declspec(dllexport) ::llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
#else
extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
#endif
    return {LLVM_PLUGIN_API_VERSION, "HuanShenObfPass", "v14", [](PassBuilder& PB) {
                PB.registerOptimizerLastEPCallback([](ModulePassManager& MPM, OptimizationLevel
#if LLVM_VERSION_MAJOR >= 20
                                                      ,
                                                      ThinOrFullLTOPhase
#endif
                                                   ) { MPM.addPass(HuanShenObfPass()); });
            }};
}
