package org.pwharned.ast

sealed trait SelectStatement:
  def location: Option[SourceLocation]

object SelectStatement:
  case class Select(
      ctes: List[Cte],
      selectClause: SelectClause,
      from: Option[FromClause],
      where: Option[WhereClause],
      groupBy: Option[GroupByClause],
      having: Option[HavingClause],
      orderBy: Option[OrderByClause],
      limit: Option[LimitClause],
      offset: Option[OffsetClause],
      location: Option[SourceLocation] = None
  ) extends SelectStatement

case class Cte(
    name: Identifier,
    columnNames: Option[List[Identifier]],
    query: SelectStatement,
    location: Option[SourceLocation] = None
)

sealed trait SelectClause
object SelectClause:
  case class SelectItems(
      items: List[SelectItem],
      distinct: Boolean = false
  ) extends SelectClause

sealed trait SelectItem
object SelectItem:
  case class Wildcard(
      qualifier: Option[Identifier] = None
  ) extends SelectItem

  case class Expression(
      expr: Expr,
      alias: Option[Identifier] = None
  ) extends SelectItem

sealed trait Expr:
  def location: Option[SourceLocation]

object Expr:
  case class Column(
      name: Identifier,
      table: Option[Identifier] = None,
      location: Option[SourceLocation] = None
  ) extends Expr

  case class Literal(
      value: LiteralValue,
      location: Option[SourceLocation] = None
  ) extends Expr

  case class FunctionCall(
      name: Identifier,
      args: List[Expr],
      distinct: Boolean = false,
      location: Option[SourceLocation] = None
  ) extends Expr

  case class BinaryOp(
      left: Expr,
      op: BinaryOperator,
      right: Expr,
      location: Option[SourceLocation] = None
  ) extends Expr

  case class UnaryOp(
      op: UnaryOperator,
      operand: Expr,
      location: Option[SourceLocation] = None
  ) extends Expr

  case class CaseExpr(
      operand: Option[Expr],
      whenClauses: List[WhenClause],
      elseExpr: Option[Expr],
      location: Option[SourceLocation] = None
  ) extends Expr

  case class Subquery(
      query: SelectStatement,
      location: Option[SourceLocation] = None
  ) extends Expr

  case class Cast(
      expr: Expr,
      targetType: DataType,
      location: Option[SourceLocation] = None
  ) extends Expr

case class WhenClause(condition: Expr, result: Expr)

sealed trait LiteralValue
object LiteralValue:
  case class StringLit(value: String) extends LiteralValue
  case class IntLit(value: Long) extends LiteralValue
  case class DecimalLit(value: BigDecimal) extends LiteralValue
  case class BoolLit(value: Boolean) extends LiteralValue
  case class NullLit() extends LiteralValue

enum BinaryOperator:
  case Add, Subtract, Multiply, Divide, Modulo
  case Equal, NotEqual, LessThan, LessThanOrEqual, GreaterThan, GreaterThanOrEqual
  case And, Or
  case Like, NotLike, In, NotIn
  case Is, IsNot
  case Concat

enum UnaryOperator:
  case Not, Negate, IsNull, IsNotNull

sealed trait FromClause
object FromClause:
  case class Tables(sources: List[TableSource]) extends FromClause

sealed trait TableSource
object TableSource:
  case class Table(
      name: Identifier,
      alias: Option[Identifier] = None,
      location: Option[SourceLocation] = None
  ) extends TableSource

  case class Join(
      left: TableSource,
      right: TableSource,
      joinType: JoinType,
      condition: Option[JoinCondition],
      location: Option[SourceLocation] = None
  ) extends TableSource

  case class SubquerySource(
      query: SelectStatement,
      alias: Identifier,
      location: Option[SourceLocation] = None
  ) extends TableSource

enum JoinType:
  case Inner, Left, Right, Full, Cross

sealed trait JoinCondition
object JoinCondition:
  case class On(expr: Expr) extends JoinCondition
  case class Using(columns: List[Identifier]) extends JoinCondition

case class WhereClause(condition: Expr)
case class GroupByClause(expressions: List[Expr])
case class HavingClause(condition: Expr)
case class OrderByClause(items: List[OrderByItem])
case class OrderByItem(expr: Expr, direction: OrderDirection, nullsOrder: Option[NullsOrder])

enum OrderDirection:
  case Asc, Desc

enum NullsOrder:
  case First, Last

case class LimitClause(count: Long)
case class OffsetClause(count: Long)
