package org.pwharned.ast

sealed trait DdlStatement:
  def location: Option[SourceLocation]

object DdlStatement:
  case class CreateTable(
      name: Identifier,
      columns: List[ColumnDef],
      tableConstraints: List[TableConstraint],
      ifNotExists: Boolean = false,
      location: Option[SourceLocation] = None
  ) extends DdlStatement

  case class CreateIndex(
      name: Identifier,
      tableName: Identifier,
      columns: List[Identifier],
      unique: Boolean = false,
      location: Option[SourceLocation] = None
  ) extends DdlStatement

  case class AlterTable(
      name: Identifier,
      action: AlterAction,
      location: Option[SourceLocation] = None
  ) extends DdlStatement

sealed trait AlterAction
object AlterAction:
  case class AddColumn(column: ColumnDef) extends AlterAction
  case class DropColumn(name: Identifier) extends AlterAction
  case class ModifyColumn(column: ColumnDef) extends AlterAction

case class ColumnDef(
    name: Identifier,
    dataType: DataType,
    nullable: Boolean = true,
    defaultValue: Option[DefaultValue] = None,
    constraints: List[ColumnConstraint] = Nil,
    location: Option[SourceLocation] = None
)

sealed trait DefaultValue
object DefaultValue:
  case class LiteralValue(value: String) extends DefaultValue
  case class CurrentTimestamp() extends DefaultValue
  case class CurrentDate() extends DefaultValue
  case class Null() extends DefaultValue
  case class Expression(expr: String) extends DefaultValue

sealed trait ColumnConstraint
object ColumnConstraint:
  case class PrimaryKey(autoIncrement: Boolean = false) extends ColumnConstraint
  case class Unique() extends ColumnConstraint
  case class Check(expression: String) extends ColumnConstraint
  case class References(
      table: Identifier,
      column: Identifier,
      onDelete: Option[ReferentialAction] = None,
      onUpdate: Option[ReferentialAction] = None
  ) extends ColumnConstraint

sealed trait TableConstraint
object TableConstraint:
  case class PrimaryKey(columns: List[Identifier]) extends TableConstraint
  case class Unique(columns: List[Identifier]) extends TableConstraint
  case class ForeignKey(
      columns: List[Identifier],
      referencedTable: Identifier,
      referencedColumns: List[Identifier],
      onDelete: Option[ReferentialAction] = None,
      onUpdate: Option[ReferentialAction] = None
  ) extends TableConstraint
  case class Check(expression: String) extends TableConstraint

enum ReferentialAction:
  case Cascade
  case SetNull
  case SetDefault
  case Restrict
  case NoAction
