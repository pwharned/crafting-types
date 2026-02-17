// File: HkdForMinimal.scala
package org.pwharned

import scala.quoted.*
import scala.deriving.Mirror
import scala.language.dynamics

// ============================================================================
// PART 1: Helper typeclasses and utilities
// ============================================================================

trait TypeName[T]:
  def value: String

object TypeName:
  inline given derived[T]: TypeName[T] = ${ derivedImpl[T] }

  private def derivedImpl[T: Type](using q: Quotes): Expr[TypeName[T]] =
    import q.reflect.*
    val name = TypeRepr.of[T].typeSymbol.name
    '{ new TypeName[T] { def value = ${ Expr(name) } } }

extension (using q: Quotes)(tpe: q.reflect.TypeRepr)
  def caseFieldsWithTypes: List[(String, q.reflect.TypeRepr)] =
    import q.reflect.*
    tpe.typeSymbol.caseFields.map { symbol =>
      (symbol.name, tpe.memberType(symbol).widen)
    }

def tupleToTypeReprs[T <: Tuple: Type](using q: Quotes): Seq[q.reflect.TypeRepr] =
  import q.reflect.*
  Type.of[T] match
    case '[head *: tail] => TypeRepr.of[head] +: tupleToTypeReprs[tail]
    case '[EmptyTuple]   => Seq.empty

// ============================================================================
// PART 2: The opaque type and implementation class
// ============================================================================

opaque type HkdFor[T, F[_]] <: Dynamic & Product = HkdForImpl[T]

private class HkdForImpl[T](elems: (String, Any)*)(using
    m: Mirror.ProductOf[T],
    tName: TypeName[T]
) extends Dynamic,
      Product:

  // Add a getter method that doesn't conflict with Dynamic
  def getField(index: Int): Any = fields(index)

  private val fields = Array.from(elems.map(_._2))

  override def equals(that: Any): Boolean = that match
    case that: HkdForImpl[?] => (that.fields sameElements this.fields)
    case _                   => false

  override def toString = s"HkdFor[${tName.value}, ?](${fields.mkString(", ")})"

  def canEqual(that: Any): Boolean = that.isInstanceOf[HkdForImpl[?]]
  def productArity: Int = fields.length
  def productElement(n: Int): Any = fields(n)

// ============================================================================
// PART 3: Extension method for selectDynamic
// ============================================================================

// Extension on HkdFor (the opaque type), NOT HkdForImpl!
extension [T, F[_]](self: HkdFor[T, F])
  inline def selectDynamic(name: String)(using m: Mirror.ProductOf[T]): Any =
    ${ selectDynamicImpl[T, F]('self, 'name, 'm) }

private def selectDynamicImpl[T: Type, F[_]: Type](using q: Quotes)(
    self: Expr[HkdFor[T, F]], // <-- Changed to HkdFor[T, F]
    name: Expr[String],
    m: Expr[Mirror.ProductOf[T]]
): Expr[Any] =
  import q.reflect.*

  val fieldNames = m match
    case '{
          type elems <: Tuple;
          $m: Mirror.ProductOf[s] { type MirroredElemLabels = `elems` }
        } =>
      tupleToTypeReprs[elems].map {
        case ConstantType(StringConstant(fieldName)) => fieldName
        case t =>
          throw AssertionError(
            s"Expected MirroredElemLabel to be String constant, was: ${t.show}"
          )
      }

  fieldNames.indexOf(name.valueOrAbort) match
    case -1 => report.errorAndAbort(s"No such field: ${name.valueOrAbort}", name)
    case i  =>
      // Cast to HkdForImpl to access getField
      '{ $self.asInstanceOf[HkdForImpl[T]].getField(${ Expr(i) }) }

// ============================================================================
// PART 4: Structural refinement for static typing
// ============================================================================

class RefinementHelper[T] private ():
  type Out[F[_]] <: HkdFor[T, F]

object RefinementHelper:
  private def indirectlyCallCtor[T]() = new RefinementHelper[T]

  transparent inline given [T]: RefinementHelper[T] = ${ givenRefinementHelperImpl[T] }

  private def givenRefinementHelperImpl[T: Type](using q: Quotes): Expr[RefinementHelper[T]] =
    import q.reflect.*

    val outTypeRepr = TypeLambda(
      List("F"),
      boundsFn = _ =>
        List(
          TypeBounds.upper(
            TypeLambda(
              List("_"),
              boundsFn = _ => List(TypeBounds.empty),
              bodyFn = _ => TypeRepr.of[Any]
            )
          )
        ),
      bodyFn = lambdaF =>
        type F[_]
        given Type[F] = lambdaF.param(0).asType.asInstanceOf

        TypeRepr.of[T].caseFieldsWithTypes.foldLeft(TypeRepr.of[HkdFor[T, F]]) { case (refinementTypeRepr, (fieldName, fieldTypeRepr)) =>
          fieldTypeRepr.asType match
            case '[fieldType] =>
              Refinement(refinementTypeRepr, fieldName, TypeRepr.of[F[fieldType]])
        }
    )

    type OutGen[F[_]]
    given Type[OutGen] = outTypeRepr.asType.asInstanceOf

    '{
      RefinementHelper
        .indirectlyCallCtor[T]()
        .asInstanceOf[RefinementHelper[T] { type Out[F[_]] = OutGen[F] }]
    }

given applyRefinement[T, F[_]](using
    refinementHelper: RefinementHelper[T]
): Conversion[HkdFor[T, F], refinementHelper.Out[F]] =
  new Conversion:
    override def apply(x: HkdFor[T, F]): refinementHelper.Out[F] =
      x.asInstanceOf[refinementHelper.Out[F]]

// ============================================================================
// PART 5: Constructor
// ============================================================================

object HkdFor extends Dynamic:

  inline def applyDynamicNamed[T, F[_]](methodName: "apply")(
      inline args: (String, Any)*
  ) = ${ applyDynamicNamedImpl[T, F]('methodName, 'args) }

  private def applyDynamicNamedImpl[T: Type, F[_]: Type](
      methodNameExpr: Expr[String],
      argsExpr: Expr[Seq[(String, Any)]]
  )(using q: Quotes): Expr[HkdFor[T, F]] =
    import q.reflect.*

    val parsedArgs: Seq[(String, Expr[Any])] = argsExpr match
      case Varargs(args) =>
        args.map {
          case '{ ($labelExpr: String, $valueExpr: Any) } =>
            (labelExpr.valueOrAbort, valueExpr)
          case _ =>
            report.errorAndAbort("Expected named arguments (String, Any)")
        }
      case _ => report.errorAndAbort("Expected varargs sequence")

    val ctorArgs = Expr.ofSeq(
      parsedArgs.map { case (name, expr) =>
        Expr.ofTuple((Expr(name), expr))
      }
    )

    val tMirror = Expr
      .summon[Mirror.ProductOf[T]]
      .getOrElse(
        report.errorAndAbort(s"No Mirror.ProductOf for ${Type.show[T]}")
      )
    val tName = Expr
      .summon[TypeName[T]]
      .getOrElse(
        report.errorAndAbort(s"No TypeName for ${Type.show[T]}")
      )

    '{
      new HkdForImpl[T](${ ctorArgs }*)(using $tMirror, $tName)
        .asInstanceOf[HkdFor[T, F]]
    }
