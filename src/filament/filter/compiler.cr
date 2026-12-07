# =============================================================================
# compiler.cr - Bytecode compiler for the FQL register virtual machine
# =============================================================================
#
# Compiles an FQL AST into linear register bytecode with short-circuit jump
# optimization for boolean disjunctions and conjunctions.
#
# Author: filament contributors
# License: MIT
# =============================================================================

require "./ast"
require "./bytecode"

module Filament
  module Filter
    class Compiler
      @instructions = [] of Instruction
      @constants = [] of FilterConstant
      @next_reg = 0_u8
      @max_reg = 0_u8

      def initialize
      end

      # Compiles an AST expression into a CompiledFilter object
      def self.compile(expr : Expr?) : CompiledFilter
        return CompiledFilter.accept_all unless expr
        compiler = new
        res_reg = compiler.compile_expr(expr)
        compiler.emit(Instruction.new(Opcode::Return, src1: res_reg))
        CompiledFilter.new(compiler.@instructions, compiler.@constants, (compiler.@max_reg + 1).to_i32)
      end

      # Allocates a virtual register
      private def alloc_reg : UInt8
        reg = @next_reg
        @next_reg += 1_u8
        @max_reg = Math.max(@max_reg, @next_reg)
        reg
      end

      private def free_reg : Nil
        @next_reg -= 1_u8 if @next_reg > 0_u8
      end

      # Adds a value to the constant pool, returning its index
      private def add_const(val : FilterConstant) : UInt16
        idx = @constants.index(val)
        if idx
          idx.to_u16
        else
          new_idx = @constants.size.to_u16
          @constants << val
          new_idx
        end
      end

      protected def emit(ins : Instruction) : Int32
        pos = @instructions.size
        @instructions << ins
        pos
      end

      # Compiles an expression node and returns the register containing its result
      def compile_expr(expr : Expr) : UInt8
        case expr
        when NumberLiteralExpr
          dst = alloc_reg
          c_idx = add_const(expr.value)
          emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: c_idx))
          dst
        when StringLiteralExpr
          dst = alloc_reg
          c_idx = add_const(expr.value)
          emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: c_idx))
          dst
        when BoolLiteralExpr
          dst = alloc_reg
          c_idx = add_const(expr.value)
          emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: c_idx))
          dst
        when IpLiteralExpr
          dst = alloc_reg
          c_idx = add_const(expr.text)
          emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: c_idx))
          dst
        when CidrLiteralExpr
          dst = alloc_reg
          c_idx = add_const(expr)
          emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: c_idx))
          dst
        when ProtocolPresentExpr
          dst = alloc_reg
          c_idx = add_const(expr.protocol_name)
          emit(Instruction.new(Opcode::CheckProto, dst: dst, const_idx: c_idx))
          dst
        when FieldAccessExpr
          if pair = EITHER_DIRECTION_FIELDS[expr.field_name]?
            # Bare `tcp.port` is true when either side is set.
            return compile_expr(BinaryOpExpr.new(FieldAccessExpr.new(pair[0]), TokenType::Or, FieldAccessExpr.new(pair[1])))
          end
          dst = alloc_reg
          c_idx = add_const(expr.field_name)
          emit(Instruction.new(Opcode::LoadField, dst: dst, const_idx: c_idx))
          dst
        when UnaryOpExpr
          # Registers are a stack: the result must stay in the lowest register
          # this expression allocated. Negate in place rather than allocating a
          # new register and then popping it (which left the result in a freed
          # slot that the next allocation overwrote).
          sub_reg = compile_expr(expr.expr)
          emit(Instruction.new(Opcode::LogicalNot, dst: sub_reg, src1: sub_reg))
          sub_reg
        when BinaryOpExpr
          compile_binary(expr)
        else
          dst = alloc_reg
          c_idx = add_const(true)
          emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: c_idx))
          dst
        end
      end

      # Fields that match either direction of a connection, as documented in
      # docs/fql_reference.md. They are not stored by any dissector; the
      # compiler expands them into the source and destination fields.
      EITHER_DIRECTION_FIELDS = {
        "ip.addr"   => {"ip.src", "ip.dst"},
        "ipv6.addr" => {"ipv6.src", "ipv6.dst"},
        "tcp.port"  => {"tcp.src_port", "tcp.dst_port"},
        "udp.port"  => {"udp.src_port", "udp.dst_port"},
      }

      private def either_direction(expr : Expr) : {String, String}?
        expr.is_a?(FieldAccessExpr) ? EITHER_DIRECTION_FIELDS[expr.field_name]? : nil
      end

      # Rewrites a comparison on an either-direction field into the source
      # and destination comparisons. `!=` must hold for both sides (the
      # packet does not involve that value at all); every other operator
      # matches if either side matches.
      private def expand_either_direction(expr : BinaryOpExpr) : Expr?
        combine = expr.op == TokenType::Ne ? TokenType::And : TokenType::Or
        if pair = either_direction(expr.left)
          BinaryOpExpr.new(
            BinaryOpExpr.new(FieldAccessExpr.new(pair[0]), expr.op, expr.right),
            combine,
            BinaryOpExpr.new(FieldAccessExpr.new(pair[1]), expr.op, expr.right))
        elsif pair = either_direction(expr.right)
          BinaryOpExpr.new(
            BinaryOpExpr.new(expr.left, expr.op, FieldAccessExpr.new(pair[0])),
            combine,
            BinaryOpExpr.new(expr.left, expr.op, FieldAccessExpr.new(pair[1])))
        end
      end

      # Compiles binary operators with short-circuit evaluation for AND / OR
      private def compile_binary(expr : BinaryOpExpr) : UInt8
        case expr.op
        when TokenType::And
          compile_short_circuit_and(expr)
        when TokenType::Or
          compile_short_circuit_or(expr)
        else
          if expanded = expand_either_direction(expr)
            return compile_expr(expanded)
          end
          left_reg = compile_expr(expr.left)
          right_reg = compile_expr(expr.right)
          # Result goes into left_reg (the VM reads both operands before
          # writing dst), so only right_reg is popped and the result stays live.
          dst = left_reg

          op_code = case expr.op
                    when TokenType::Eq    then Opcode::CmpEq
                    when TokenType::Ne    then Opcode::CmpNe
                    when TokenType::Lt    then Opcode::CmpLt
                    when TokenType::Le    then Opcode::CmpLe
                    when TokenType::Gt    then Opcode::CmpGt
                    when TokenType::Ge    then Opcode::CmpGe
                    when TokenType::Match then Opcode::CmpMatch
                    when TokenType::In    then Opcode::CheckCidr
                    else                       Opcode::CmpEq
                    end

          emit(Instruction.new(op_code, dst: dst, src1: left_reg, src2: right_reg))
          free_reg # right_reg
          dst
        end
      end

      # Short-circuit logical AND
      private def compile_short_circuit_and(expr : BinaryOpExpr) : UInt8
        dst = alloc_reg
        false_const = add_const(false)
        true_const = add_const(true)

        left_reg = compile_expr(expr.left)
        jump_false_idx = emit(Instruction.new(Opcode::JumpIfFalse, src1: left_reg, target: 0))

        right_reg = compile_expr(expr.right)
        true_reg = alloc_reg
        emit(Instruction.new(Opcode::LoadConst, dst: true_reg, const_idx: true_const))
        emit(Instruction.new(Opcode::CmpEq, dst: dst, src1: right_reg, src2: true_reg))
        free_reg

        jump_end_idx = emit(Instruction.new(Opcode::Jump, target: 0))

        false_target = @instructions.size
        @instructions[jump_false_idx] = @instructions[jump_false_idx].with_target(false_target)
        emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: false_const))

        end_target = @instructions.size
        @instructions[jump_end_idx] = @instructions[jump_end_idx].with_target(end_target)

        free_reg
        free_reg
        dst
      end

      # Short-circuit logical OR
      private def compile_short_circuit_or(expr : BinaryOpExpr) : UInt8
        dst = alloc_reg
        true_const = add_const(true)

        left_reg = compile_expr(expr.left)
        jump_true_idx = emit(Instruction.new(Opcode::JumpIfTrue, src1: left_reg, target: 0))

        right_reg = compile_expr(expr.right)
        true_reg = alloc_reg
        emit(Instruction.new(Opcode::LoadConst, dst: true_reg, const_idx: true_const))
        emit(Instruction.new(Opcode::CmpEq, dst: dst, src1: right_reg, src2: true_reg))
        free_reg

        jump_end_idx = emit(Instruction.new(Opcode::Jump, target: 0))

        true_target = @instructions.size
        @instructions[jump_true_idx] = @instructions[jump_true_idx].with_target(true_target)
        emit(Instruction.new(Opcode::LoadConst, dst: dst, const_idx: true_const))

        end_target = @instructions.size
        @instructions[jump_end_idx] = @instructions[jump_end_idx].with_target(end_target)

        free_reg
        free_reg
        dst
      end
    end
  end
end
