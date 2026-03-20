from flask import Flask, render_template, request, redirect, url_for, jsonify, flash, session, make_response
from flask_mysqldb import MySQL
import jwt
import datetime
import requests
import MySQLdb.cursors
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

app = Flask(__name__)

# --- CONFIGURACIÓN DE SEGURIDAD ---
app.config['SECRET_KEY'] = 'tu_llave_secreta_super_segura' 
app.config['JWT_EXPIRATION_DELTA'] = datetime.timedelta(hours=1)

# --- CONFIGURACIÓN DE BASE DE DATOS ---
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = '' 
app.config['MYSQL_DB'] = 'proyecto_web'
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

mysql = MySQL(app)

# --- FUNCIÓN GLOBAL DE PERMISOS (LÓGICA SUPER USUARIO) ---
def tiene_permiso(modulo_nombre, tipo_permiso):
    # 1. El usuario 'admin' o cualquier perfil marcado como bitAdministrador tiene TODO el acceso
    if session.get('usuario') == 'admin' or session.get('es_admin') == 1:
        return True
    
    # 2. Validación para usuarios mortales
    permisos = session.get('permisos', [])
    for p in permisos:
        if p['strNombreModulo'] == modulo_nombre:
            if p.get(tipo_permiso) == 1:
                return True
    return False

@app.context_processor
def utility_processor():
    return dict(tiene_permiso=tiene_permiso)

# --- DECORADOR JWT ---
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get('x-access-token')
        if not token:
            return redirect(url_for('login')) 
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        except:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

# --- RUTAS DE ACCESO ---
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        usuario_input = request.form.get('usuario')
        password_input = request.form.get('password')
        recaptcha_response = request.form.get('g-recaptcha-response')
        secret_key = '6Ldo_IMsAAAAAIf-xBc21Olm_R5fW3amZzbodJi1' 
        payload = {'secret': secret_key, 'response': recaptcha_response}
        
        try:
            res = requests.post('https://www.google.com/recaptcha/api/siteverify', data=payload)
            result = res.json()
        except:
            flash("Error de reCAPTCHA.", "error")
            return render_template('login.html')

        if not result.get('success'): 
            flash("Verifica el reCAPTCHA.", "error")
            return render_template('login.html')

        cursor = mysql.connection.cursor()
        query = """
            SELECT u.id, u.strNombreUsuario, u.strPwd, u.idEstadoUsuario, u.idPerfil, p.bitAdministrador 
            FROM Usuario u
            JOIN Perfil p ON u.idPerfil = p.id
            WHERE u.strNombreUsuario = %s
        """
        cursor.execute(query, (usuario_input,))
        user = cursor.fetchone()

        if user:
            if user['idEstadoUsuario'] != 1:
                flash("Usuario inactivo.", "warning")
                return render_template('login.html')

            if check_password_hash(user['strPwd'], password_input) or user['strPwd'] == password_input:
                cursor.execute("""
                    SELECT m.strNombreModulo, p.bitAgregar, p.bitEditar, p.bitConsulta, p.bitEliminar, p.bitDetalle
                    FROM PermisosPerfil p
                    JOIN Modulo m ON p.idModulo = m.id
                    WHERE p.idPerfil = %s
                """, (user['idPerfil'],))
                
                session['permisos'] = cursor.fetchall()
                session['usuario'] = user['strNombreUsuario']
                session['es_admin'] = user['bitAdministrador']

                token = jwt.encode({
                    'user_id': user['id'],
                    'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)
                }, app.config['SECRET_KEY'], algorithm="HS256")

                resp = make_response(redirect(url_for('dashboard')))
                resp.set_cookie('x-access-token', token)
                return resp
            else:
                flash("Clave incorrecta.", "error")
        else:
            flash("Usuario no existe.", "error")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    resp = make_response(redirect(url_for('login')))
    resp.set_cookie('x-access-token', '', expires=0)
    return resp

@app.route('/registrar', methods=['GET', 'POST'])
def registrar():
    if request.method == 'POST':
        nombre = request.form.get('usuario')
        correo = request.form.get('email')
        password = request.form.get('password')
        
        # Lógica de inserción en Base de Datos
        cursor = mysql.connection.cursor()
        # Verificamos si existe
        cursor.execute("SELECT id FROM Usuario WHERE strNombreUsuario = %s", (nombre,))
        if cursor.fetchone():
            flash("El nombre de usuario ya existe", "error")
            return redirect(url_for('registrar'))
        
        # Insertar (Perfil 2 = Usuario estándar por defecto)
        hashed_pw = generate_password_hash(password)
        cursor.execute("INSERT INTO Usuario (strNombreUsuario, strCorreo, strPwd, idPerfil, idEstadoUsuario) VALUES (%s, %s, %s, 2, 1)", 
                       (nombre, correo, hashed_pw))
        mysql.connection.commit()
        
        flash("Cuenta creada con éxito. ¡Inicia sesión!", "success")
        return redirect(url_for('login'))
        
    return render_template('registro.html')

@app.route('/dashboard')
@token_required
def dashboard():
    return render_template('dashboard.html')

# --- CRUD PERFILES ---
@app.route('/perfil')
@token_required
def modulo_perfil():
    # 1. Verificación de permisos (Ahora compatible con el "Pase VIP" de Admin)
    if not tiene_permiso('Perfil', 'bitConsulta'):
        flash("Acceso denegado. No tienes permisos para consultar este módulo.", "danger")
        return redirect(url_for('dashboard'))
    
    # 2. Obtener parámetros de búsqueda
    search = request.args.get('search', '')
    
    # 3. Conexión a la BD con DictCursor para que el HTML reciba nombres de columna
    cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    
    try:
        # 4. Ejecutar consulta filtrada
        query = "SELECT id, strNombrePerfil, bitAdministrador FROM Perfil WHERE strNombrePerfil LIKE %s"
        cursor.execute(query, (f"%{search}%",))
        perfiles = cursor.fetchall()
    except Exception as e:
        flash(f"Error al cargar los perfiles: {str(e)}", "danger")
        perfiles = []
    finally:
        cursor.close()

    # 5. Renderizado de la plantilla
    return render_template(
        'perfil.html', 
        perfiles=perfiles, 
        search_term=search, 
        page=1, 
        total_pages=1
    )

@app.route('/perfil/nuevo')
@token_required
def nuevo_perfil():
    if not tiene_permiso('Perfil', 'bitAgregar'):
        flash("Sin permiso.", "danger")
        return redirect(url_for('modulo_perfil'))
    return render_template('perfil_formulario.html', perfil=None)

@app.route('/perfil/editar/<int:id>')
@token_required
def editar_perfil(id):
    if not tiene_permiso('Perfil', 'bitEditar'):
        flash("Sin permiso.", "danger")
        return redirect(url_for('modulo_perfil'))
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT * FROM Perfil WHERE id = %s", (id,))
    perfil = cursor.fetchone()
    return render_template('perfil_formulario.html', perfil=perfil)

@app.route('/perfil/guardar', methods=['POST'])
@token_required
def guardar_perfil():
    # 1. Candado de seguridad: Verificar si puede agregar
    if not tiene_permiso('Perfil', 'bitAgregar'):
        flash("Acceso denegado. No tienes permisos para crear perfiles.", "danger")
        return redirect(url_for('modulo_perfil'))

    # 2. Recibir datos del formulario
    nombre = request.form['strNombrePerfil']
    admin = 1 if request.form.get('bitAdministrador') else 0
    cursor = mysql.connection.cursor()
    
    # 3. Intentar guardar en la base de datos
    try:
        cursor.execute("INSERT INTO Perfil (strNombrePerfil, bitAdministrador) VALUES (%s, %s)", (nombre, admin))
        mysql.connection.commit()
        flash("Perfil creado exitosamente.", "success")
    except Exception as e:
        flash("Ocurrió un error al intentar crear el perfil. Verifica que el nombre no exista ya.", "danger")
        
    return redirect(url_for('modulo_perfil'))


@app.route('/perfil/actualizar/<int:id>', methods=['POST'])
@token_required
def actualizar_perfil(id):
    # 1. Candado de seguridad: Verificar si puede editar
    if not tiene_permiso('Perfil', 'bitEditar'):
        flash("Acceso denegado. No tienes permisos para actualizar perfiles.", "danger")
        return redirect(url_for('modulo_perfil'))

    # 2. Recibir datos del formulario
    nombre = request.form['strNombrePerfil']
    admin = 1 if request.form.get('bitAdministrador') else 0
    cursor = mysql.connection.cursor()
    
    # 3. Intentar actualizar en la base de datos
    try:
        cursor.execute("UPDATE Perfil SET strNombrePerfil=%s, bitAdministrador=%s WHERE id=%s", (nombre, admin, id))
        mysql.connection.commit()
        flash("Perfil actualizado exitosamente.", "success")
    except Exception as e:
        flash("Ocurrió un error al intentar actualizar el perfil.", "danger")
        
    return redirect(url_for('modulo_perfil'))

@app.route('/perfil/eliminar/<int:id>', methods=['POST'])
@token_required
def eliminar_perfil(id):
    # Validamos permisos antes de hacer cualquier cosa
    if not tiene_permiso('Perfil', 'bitEliminar'):
        return jsonify({'success': False, 'message': 'Acceso denegado. No tienes permisos para eliminar perfiles.'})
        
    cursor = mysql.connection.cursor()
    try:
        # Intentamos borrar el perfil
        cursor.execute("DELETE FROM Perfil WHERE id = %s", (id,))
        mysql.connection.commit()
        return jsonify({'success': True})
        
    except Exception as e:
        # Si da error (probablemente porque hay usuarios usando este perfil)
        return jsonify({'success': False, 'message': 'No se puede eliminar. Hay usuarios que tienen este perfil asignado.'})

# --- CRUD USUARIOS (Con Multifiltro Restaurado) ---
@app.route('/usuarios')
@token_required
def modulo_usuario():
    if not tiene_permiso('Usuarios', 'bitConsulta'):
        flash("Sin acceso.", "danger")
        return redirect(url_for('dashboard'))

    page = request.args.get('page', 1, type=int)
    search_term = request.args.get('search', '')
    perfil_filter = request.args.get('perfil', '')
    limit = 5
    offset = (page - 1) * limit
    
    cursor = mysql.connection.cursor()
    query_where = "WHERE 1=1"
    params = []
    
    if search_term:
        query_where += " AND (u.strNombreUsuario LIKE %s OR u.strNumeroCelular LIKE %s OR p.strNombrePerfil LIKE %s)"
        params.extend([f"%{search_term}%", f"%{search_term}%", f"%{search_term}%"])
        
    if perfil_filter:
        query_where += " AND u.idPerfil = %s"
        params.append(perfil_filter)

    cursor.execute(f"SELECT COUNT(*) as total FROM Usuario u JOIN Perfil p ON u.idPerfil = p.id {query_where}", tuple(params))
    total_rows = cursor.fetchone()['total']
    total_pages = (total_rows + limit - 1) // limit if total_rows > 0 else 1

    cursor.execute(f"SELECT u.*, p.strNombrePerfil as nombre_perfil FROM Usuario u JOIN Perfil p ON u.idPerfil = p.id {query_where} LIMIT %s OFFSET %s", tuple(params + [limit, offset]))
    usuarios = cursor.fetchall()
    
    cursor.execute("SELECT id, strNombrePerfil FROM Perfil")
    perfiles = cursor.fetchall()
    
    return render_template('usuario.html', usuarios=usuarios, perfiles=perfiles, page=page, total_pages=total_pages, search_term=search_term, perfil_filter=perfil_filter)

@app.route('/usuario/nuevo')
@token_required
def nuevo_usuario():
    # Verificamos si el usuario actual tiene permiso para agregar
    if not tiene_permiso('Usuarios', 'bitAgregar'):
        flash("Acceso denegado. No tienes permisos para crear usuarios.", "danger")
        return redirect(url_for('modulo_usuario'))
        
    cursor = mysql.connection.cursor()
    
    # Buscamos los perfiles en la base de datos para llenar el menú desplegable del formulario
    cursor.execute("SELECT id, strNombrePerfil FROM Perfil")
    perfiles = cursor.fetchall()
    
    # Renderizamos tu plantilla HTML (Asegúrate de que tu archivo se llame así)
    return render_template('nuevo_usuario.html', perfiles=perfiles)

@app.route('/usuario/editar/<int:id>')
@token_required
def editar_usuario(id):
    if not tiene_permiso('Usuarios', 'bitModificar'):
        flash("Acceso denegado. No tienes permisos para editar.", "danger")
        return redirect(url_for('modulo_usuario'))
        
    cursor = mysql.connection.cursor()
    # Traemos los datos actuales del usuario
    cursor.execute("SELECT * FROM Usuario WHERE id = %s", (id,))
    usuario_editar = cursor.fetchone()
    
    # Traemos los perfiles para llenar el <select> del formulario
    cursor.execute("SELECT id, strNombrePerfil FROM Perfil")
    perfiles = cursor.fetchall()
    
    # Renderizamos la nueva plantilla
    return render_template('editar_usuario.html', usuario=usuario_editar, perfiles=perfiles)

@app.route('/usuario/actualizar/<int:id>', methods=['POST'])
@token_required
def actualizar_usuario(id):
    if not tiene_permiso('Usuarios', 'bitModificar'):
        flash("Acceso denegado. No tienes permisos para editar.", "danger")
        return redirect(url_for('modulo_usuario'))
    
    nombre = request.form['strNombreUsuario']
    correo = request.form['strCorreo']
    celular = request.form.get('strNumeroCelular', '')
    perfil = request.form['idPerfil']
    estado = request.form['idEstadoUsuario']
    password = request.form.get('strPassword', '') # Puede venir vacío si no la quieren cambiar
    
    cursor = mysql.connection.cursor()
    
    # Si escribieron una nueva contraseña, la actualizamos
    if password:
        hashed_password = generate_password_hash(password)
        cursor.execute("""
            UPDATE Usuario 
            SET strNombreUsuario=%s, strCorreo=%s, strNumeroCelular=%s, 
                strPwd=%s, idPerfil=%s, idEstadoUsuario=%s 
            WHERE id=%s
        """, (nombre, correo, celular, hashed_password, perfil, estado, id))
    else:
        # Si NO escribieron contraseña, actualizamos todo lo demás MENOS la contraseña
        cursor.execute("""
            UPDATE Usuario 
            SET strNombreUsuario=%s, strCorreo=%s, strNumeroCelular=%s, 
                idPerfil=%s, idEstadoUsuario=%s 
            WHERE id=%s
        """, (nombre, correo, celular, perfil, estado, id))
        
    mysql.connection.commit()
    flash("Usuario actualizado correctamente.", "success")
    return redirect(url_for('modulo_usuario'))

from flask import jsonify # Pon esto en la parte superior de tu app.py con los demás imports

@app.route('/usuario/eliminar/<int:id>', methods=['POST'])
@token_required
def eliminar_usuario(id):
    if not tiene_permiso('Usuarios', 'bitEliminar'):
        return jsonify({'success': False, 'message': 'No tienes permisos para eliminar.'})
    
    # Opcional: Evitar que te borres a ti mismo (ajusta la clave 'user_id' según cómo manejes tus sesiones)
    if str(id) == str(session.get('user_id')):
        return jsonify({'success': False, 'message': 'No puedes eliminar tu propia cuenta en sesión.'})
        
    cursor = mysql.connection.cursor()
    try:
        cursor.execute("DELETE FROM Usuario WHERE id = %s", (id,))
        mysql.connection.commit()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': 'No se puede eliminar. Este usuario tiene registros dependientes.'})

@app.route('/usuario/guardar', methods=['POST'])
@token_required
def guardar_usuario():
    if not tiene_permiso('Usuarios', 'bitAgregar'):
        flash("Acceso denegado", "danger")
        return redirect(url_for('modulo_usuario'))
    
    nombre = request.form['strNombreUsuario']
    correo = request.form['strCorreo']
    celular = request.form.get('strNumeroCelular', '')
    password = request.form['strPassword']
    perfil = request.form['idPerfil']
    estado = request.form['idEstadoUsuario']
    
    hashed_password = generate_password_hash(password)
    cursor = mysql.connection.cursor()
    cursor.execute("INSERT INTO Usuario (strNombreUsuario, strCorreo, strNumeroCelular, strPwd, idPerfil, idEstadoUsuario) VALUES (%s, %s, %s, %s, %s, %s)", 
                   (nombre, correo, celular, hashed_password, perfil, estado))
    mysql.connection.commit()
    flash("Usuario creado", "success")
    return redirect(url_for('modulo_usuario'))

# --- MÓDULO PERMISOS (TOTALMENTE RESTAURADO) ---
@app.route('/permisos', methods=['GET', 'POST'])
@token_required
def modulo_permisos():
    if not tiene_permiso('Permisos-Perfil', 'bitConsulta'):
        flash("Acceso denegado", "danger")
        return redirect(url_for('dashboard'))

    cursor = mysql.connection.cursor()
    cursor.execute("SELECT id, strNombrePerfil FROM Perfil")
    perfiles = cursor.fetchall()
    cursor.execute("SELECT id, strNombreModulo FROM Modulo")
    modulos = cursor.fetchall()
    
    id_perfil_sel = request.args.get('id_perfil')
    permisos_actuales = {}
    
    if id_perfil_sel:
        cursor.execute("""
            SELECT idModulo, bitAgregar, bitEditar, bitConsulta, bitEliminar, bitDetalle 
            FROM PermisosPerfil 
            WHERE idPerfil = %s
        """, (id_perfil_sel,))
        for perm in cursor.fetchall():
            permisos_actuales[perm['idModulo']] = perm
            
    return render_template('permisos.html', perfiles=perfiles, modulos=modulos, id_perfil_sel=id_perfil_sel, permisos_actuales=permisos_actuales)

@app.route('/permisos/guardar', methods=['POST'])
@token_required
def guardar_permisos():
    if not tiene_permiso('Permisos-Perfil', 'bitEditar'):
        flash("No tienes permiso para modificar permisos", "danger")
        return redirect(url_for('modulo_permisos'))

    id_perfil = request.form.get('idPerfil')
    cursor = mysql.connection.cursor()
    cursor.execute("DELETE FROM PermisosPerfil WHERE idPerfil = %s", (id_perfil,))
    cursor.execute("SELECT id FROM Modulo")
    modulos = cursor.fetchall()
    
    for m in modulos:
        mid = m['id']
        bitAdd = 1 if request.form.get(f'agregar_{mid}') else 0
        bitEdit = 1 if request.form.get(f'editar_{mid}') else 0
        bitDel = 1 if request.form.get(f'eliminar_{mid}') else 0
        bitCon = 1 if request.form.get(f'consultar_{mid}') else 0
        bitDet = 1 if request.form.get(f'detalle_{mid}') else 0
        
        cursor.execute("""
            INSERT INTO PermisosPerfil (idModulo, idPerfil, bitAgregar, bitEditar, bitConsulta, bitEliminar, bitDetalle)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (mid, id_perfil, bitAdd, bitEdit, bitCon, bitDel, bitDet))
    
    mysql.connection.commit()
    flash("Permisos actualizados", "success")
    return redirect(url_for('modulo_permisos', id_perfil=id_perfil))

# --- CRUD MODULOS ---
@app.route('/modulo')
@token_required
def vista_modulos():
    if not tiene_permiso('Modulo', 'bitConsulta'):
        flash("Acceso denegado", "danger")
        return redirect(url_for('dashboard'))
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT * FROM Modulo ORDER BY strNombreModulo ASC")
    modulos = cursor.fetchall()
    return render_template('modulo.html', modulos=modulos)

@app.route('/modulo/actualizar', methods=['POST'])
@token_required  # <-- Agregamos el candado JWT para que sea igual de segura que el resto
def actualizar_modulo():
    # 1. Verificar que tenga permisos de EDICIÓN o sea Admin.
    # Corregimos 'bitModificacion' por 'bitEditar' que es el nombre real en tu BD
    if not tiene_permiso('Modulo', 'bitEditar') and session.get('es_admin') != 1:
        flash('Acceso denegado: No tienes permiso para editar módulos.', 'danger')
        return redirect('/modulo')

    # 2. Procesamos la actualización
    id_modulo = request.form['id_modulo']
    nuevo_nombre = request.form['nombre_modulo']
    
    try:
        cursor = mysql.connection.cursor()
        
        # ¡CORRECCIÓN AQUÍ! Cambiamos 'modulos' por 'Modulo'
        cursor.execute("""
            UPDATE Modulo 
            SET strNombreModulo = %s 
            WHERE id = %s
        """, (nuevo_nombre, id_modulo))
        
        mysql.connection.commit()
        cursor.close()
        
        flash('Módulo actualizado correctamente.', 'success')
        
    except Exception as e:
        flash(f'Ocurrió un error al actualizar el módulo: {str(e)}', 'danger')
        
    return redirect(url_for('vista_modulos'))

@app.route('/modulo/guardar', methods=['POST'])
@token_required
def guardar_modulo():
    # 1. ¡Aquí ponemos el candado de seguridad!
    if not tiene_permiso('Modulo', 'bitAgregar'):
        flash("Acceso denegado. No tienes permisos para crear nuevos módulos.", "danger")
        return redirect(url_for('vista_modulos'))

    # 2. Si pasa la validación, guardamos el módulo
    nombre = request.form.get('nombre_modulo')
    cursor = mysql.connection.cursor()
    
    try:
        cursor.execute("INSERT INTO Modulo (strNombreModulo) VALUES (%s)", (nombre,))
        mysql.connection.commit()
        flash("Módulo creado exitosamente.", "success")
    except Exception as e:
        flash("Ocurrió un error al intentar guardar el módulo.", "danger")
        
    return redirect(url_for('vista_modulos'))

from flask import jsonify # Asegúrate de tener este import al inicio de tu app.py

@app.route('/modulo/eliminar/<int:id>', methods=['POST'])
@token_required
def eliminar_modulo(id):
    if not tiene_permiso('Modulo', 'bitEliminar'):
        return jsonify({'success': False, 'message': 'Acceso denegado. No tienes permisos para eliminar.'})
        
    cursor = mysql.connection.cursor()
    try:
        # Intentamos borrar el módulo
        cursor.execute("DELETE FROM Modulo WHERE id = %s", (id,))
        mysql.connection.commit()
        return jsonify({'success': True})
        
    except Exception as e:
        # Si hay un error de llaves foráneas u otro problema
        return jsonify({'success': False, 'message': 'No se puede eliminar. Este módulo tiene permisos o registros dependientes.'})

# ==========================================
# VISTAS: INFORMACIÓN ESTÁTICA Y CRUDS FALSOS
# ==========================================

# --- GRUPO 1 ---
@app.route('/seguridad/principal-1')
@token_required
def principal_1():
    if not tiene_permiso('Principal 1', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal_1.html') 

@app.route('/seguridad/principal-1-1')
@token_required
def principal_1_1():
    if not tiene_permiso('Principal 1.1', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal1_1.html') 

@app.route('/seguridad/principal-1-2')
@token_required
def principal_1_2():
    if not tiene_permiso('Principal 1.2', 'bitConsulta'): 
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal1_2.html') 


# --- GRUPO 2 ---
@app.route('/seguridad/principal-2')
@token_required
def principal_2():
    if not tiene_permiso('Principal 2', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal_2.html') 

@app.route('/seguridad/principal-2-1')
@token_required
def principal_2_1():
    if not tiene_permiso('Principal 2.1', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal2_1.html') 

@app.route('/seguridad/principal-2-2')
@token_required
def principal_2_2():
    if not tiene_permiso('Principal 2.2', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal2_2.html') 


# --- GRUPO 3 ---
@app.route('/seguridad/principal-3')
@token_required
def principal_3():
    if not tiene_permiso('Principal 3', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal_3.html') 

@app.route('/seguridad/principal-3-1')
@token_required
def principal_3_1():
    if not tiene_permiso('Principal 3.1', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal3_1.html') 

@app.route('/seguridad/principal-3-2')
@token_required
def principal_3_2():
    if not tiene_permiso('Principal 3.2', 'bitConsulta'):
        flash("Acceso denegado.", "danger")
        return redirect(url_for('dashboard'))
    return render_template('principal3_2.html')

@app.errorhandler(404)
def page_not_found(e):
    return render_template('error.html'), 404

if __name__ == '__main__':
    app.run(debug=True)